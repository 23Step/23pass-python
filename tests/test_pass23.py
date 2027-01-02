import asyncio
import base64
import json
import time
import unittest
import urllib.error
import urllib.parse
from io import BytesIO
from typing import Any, Dict

from pass23 import (
    Pass23ASGIMiddleware,
    Pass23Config,
    Pass23Guard,
    Pass23WSGIMiddleware,
    canonicalize_pathname,
    verify_token,
)


class _FakeResp:
    def __init__(self, payload: dict, status: int = 200, headers: dict | None = None):
        self._bytes = json.dumps(payload).encode("utf-8")
        self.status = status
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._bytes

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Pass23PythonSdkTests(unittest.TestCase):
    def test_canonicalize_pathname(self):
        self.assertEqual(canonicalize_pathname("/%61dmin/users"), "/admin/users")
        self.assertEqual(canonicalize_pathname("/public/../admin"), "/admin")

    def test_route_guard_and_geo_jump_revocation(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py",
            "hostname": "portal.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "auto"},
                {"pattern": "/checkout/*", "methods": ["GET"], "gate_policy": "foreign_only", "unauth_action": "redirect"},
            ],
            "gate_policy": "foreign_only",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "bypass_paths": ["/health"],
            "au_vpn_asns": [9009],
        }

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-v1"'})
        verify_cb_state_hash: Dict[str, str] = {"current": ""}

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-v1"'})
            if req.full_url.endswith("/api/v1/verify"):
                return _FakeResp({
                    "valid": True,
                    "user_id": "usr_py_1",
                    "country": "AU",
                    "kyc_lane": "default_id_sms",
                    "token_use": "callback",
                    "cb_state_hash": verify_cb_state_hash["current"],
                })
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py",
                secret_key="sk_live_py_secret",
                trusted_geo_provider="cloudflare",
            ),
            opener=fake_opener,
        )

        # Public route passes
        ctx, resp = guard.evaluate(
            method="GET", path="/pricing", query_string="", scheme="https",
            host="portal.example.com.au", headers={"CF-IPCountry": "US", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertEqual(ctx.decision, "unmatched_passthrough")

        # Unauthenticated /admin redirects 302
        ctx, resp = guard.evaluate(
            method="GET", path="/admin/panel", query_string="", scheme="https",
            host="portal.example.com.au", headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        state_cookie = next(
            (v.split(";")[0] for k, v in resp[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        self.assertTrue(state_cookie.startswith("__Host-23pass_cb_state="))
        verify_cb_state_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in resp[1])["location"]).query
        )["cb_state_hash"][0]

        # Callback WITHOUT state cookie is rejected 403 (Login CSRF defense)
        _, no_state_resp = guard.evaluate(
            method="POST", path="/__23pass/callback", query_string="", scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body_bytes=b"pass_token=valid_tok&next=%2Fadmin%2Fpanel",
        )
        self.assertIsNotNone(no_state_resp)
        self.assertEqual(no_state_resp[0], 403)

        # Callback WITH valid state cookie sets 30-day cookie
        ctx, resp = guard.evaluate(
            method="POST", path="/__23pass/callback", query_string="", scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": state_cookie},
            body_bytes=b"pass_token=valid_tok&next=%2Fadmin%2Fpanel",
        )
        self.assertEqual(resp[0], 303)
        set_cookie = dict(resp[1])["set-cookie"]
        cookie_pair = set_cookie.split(";")[0]

        # Valid AU cookie passes locally
        ctx, resp = guard.evaluate(
            method="GET", path="/admin/panel", query_string="", scheme="https",
            host="portal.example.com.au", headers={"Cookie": cookie_pair, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.user_id, "usr_py_1")

        # Stolen cookie replayed from RU is immediately revoked
        ctx, resp = guard.evaluate(
            method="GET", path="/admin/panel", query_string="", scheme="https",
            host="portal.example.com.au", headers={"Cookie": cookie_pair, "CF-IPCountry": "RU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        pl_state_cookie = next(
            (v.split(";")[0] for k, v in resp[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        verify_cb_state_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in resp[1])["location"]).query
        )["cb_state_hash"][0]

        # Overseas Australian verifying from PL can browse from PL (no redirect loop), but PL->RU jump revokes
        ctx, resp = guard.evaluate(
            method="POST", path="/__23pass/callback", query_string="", scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "PL", "Cookie": pl_state_cookie},
            body_bytes=b"pass_token=valid_tok&next=%2Fadmin%2Fpanel",
        )
        self.assertEqual(resp[0], 303)
        pl_cookie = dict(resp[1])["set-cookie"].split(";")[0]

        ctx, resp = guard.evaluate(
            method="GET", path="/admin/panel", query_string="", scheme="https",
            host="portal.example.com.au", headers={"Cookie": pl_cookie, "CF-IPCountry": "PL", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.country, "PL")

        ctx, resp = guard.evaluate(
            method="GET", path="/admin/panel", query_string="", scheme="https",
            host="portal.example.com.au", headers={"Cookie": pl_cookie, "CF-IPCountry": "RU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

    def test_action_widget_verify_token_and_wsgi(self):
        res = verify_token(
            token="tok_123",
            secret_key="sk_live_py",
            opener=lambda req, timeout=3: _FakeResp({"valid": True, "country": "AU", "kyc_lane": "lite_sms"}),
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.kyc_lane, "lite_sms")

        app = Pass23WSGIMiddleware(
            lambda env, start: (start("200 OK", [("Content-Type", "text/plain")]), [b"ok"])[1],
            Pass23Config(
                site_key="pk_live_py",
                secret_key="sk_live_py",
                local_only=True,
                fallback_policy={"hostname": "portal.example.com.au", "route_strategy": "protect_listed", "protected_routes": []},
            ),
        )
        captured = []
        out = b"".join(app({"REQUEST_METHOD": "GET", "PATH_INFO": "/public", "HTTP_HOST": "portal.example.com.au", "wsgi.input": BytesIO(b"")}, lambda s, h: captured.append(s)))
        self.assertEqual(out, b"ok")
        self.assertEqual(captured[0], "200 OK")

    def test_callback_blocks_silent_tokens_and_enforces_cookie_lane_and_strength(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_sec",
            "hostname": "portal.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {
                    "pattern": "/admin/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "unauth_action": "auto",
                },
                {
                    "pattern": "/lite/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "lite",
                    "unauth_action": "auto",
                },
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "au_vpn_asns": [9009],
        }

        verify_payloads = {
            "tok_fastpath": {
                "valid": True,
                "user_id": "au_domestic_fastpath",
                "country": "AU",
                "kyc_lane": "domestic_fastpath",
                "kyc_strength": "lite",
                "token_use": "sdk_action",
            },
            "tok_sdk_action": {
                "valid": True,
                "user_id": "usr_human_action",
                "country": "AU",
                "kyc_lane": "default_id_sms",
                "kyc_strength": "standard",
                "token_use": "sdk_action",
            },
            "tok_lite": {
                "valid": True,
                "user_id": "usr_lite_1",
                "country": "AU",
                "kyc_lane": "lite_sms",
                "kyc_strength": "lite",
            },
        }
        seen_required_strengths = []

        lite_state_hash = {"current": ""}

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-sec-v1"'})
            if req.full_url.endswith("/api/v1/verify"):
                body = json.loads(req.data.decode("utf-8"))
                seen_required_strengths.append(body.get("required_strength"))
                res_obj = dict(verify_payloads[body["token"]])
                if body["token"] == "tok_lite" and lite_state_hash["current"]:
                    res_obj["token_use"] = "callback"
                    res_obj["cb_state_hash"] = lite_state_hash["current"]
                return _FakeResp(res_obj, 200)
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        guard = Pass23Guard(
            Pass23Config(site_key="pk_live_py_sec", secret_key="sk_live_py_sec"),
            opener=fake_opener,
        )

        # 1. domestic_fastpath and sdk_action tokens MUST be rejected at /__23pass/callback with no cookie
        for bad_tok in ("tok_fastpath", "tok_sdk_action"):
            ctx, resp = guard.evaluate(
                method="POST",
                path="/__23pass/callback",
                query_string="",
                scheme="https",
                host="portal.example.com.au",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body_bytes=f"pass_token={bad_tok}&next=%2Fadmin%2Fpanel".encode("utf-8"),
            )
            self.assertIsNone(ctx)
            self.assertIsNotNone(resp)
            self.assertEqual(resp[0], 403)
            self.assertNotIn("set-cookie", dict(resp[1]))

        self.assertTrue(all(s == "lite" for s in seen_required_strengths))

        # 2. A cookie signed with lane=domestic_fastpath is rejected by _verify_cookie
        forged_fastpath_cookie = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "au_domestic_fastpath",
                "aud": "portal.example.com.au",
                "country": "AU",
                "lane": "domestic_fastpath",
                "strength": "lite",
                "exp": 4102444800,
            }
        )
        ctx, resp = guard.evaluate(
            method="GET",
            path="/lite/feed",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": forged_fastpath_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        lite_state_cookie = next(
            (v.split(";")[0] for k, v in resp[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        lite_state_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in resp[1])["location"]).query
        )["cb_state_hash"][0]

        # 3. Legitimate lite_sms callback cookie passes /lite/* but is rejected on standard /admin/*
        ctx, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": lite_state_cookie},
            body_bytes=b"pass_token=tok_lite&next=%2Flite%2Ffeed",
        )
        self.assertEqual(resp[0], 303)
        lite_cookie = dict(resp[1])["set-cookie"].split(";")[0]

        ctx, resp = guard.evaluate(
            method="GET",
            path="/lite/feed",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": lite_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.strength, "lite")

        ctx, resp = guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": lite_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

    def test_bank_and_strong_lanes_callback_enforcement(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_bank",
            "hostname": "portal.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {
                    "pattern": "/lite/*",
                    "methods": ["GET"],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "lite",
                    "unauth_action": "redirect",
                },
                {
                    "pattern": "/standard/*",
                    "methods": ["GET"],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "unauth_action": "redirect",
                },
                {
                    "pattern": "/strong/*",
                    "methods": ["GET"],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "strong",
                    "unauth_action": "redirect",
                },
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
        }

        verify_payloads = {
            "tok_lite_bank": {
                "valid": True,
                "user_id": "usr_lite_bank",
                "country": "AU",
                "kyc_lane": "lite_bank",
                "kyc_strength": "lite",
            },
            "tok_std_bank": {
                "valid": True,
                "user_id": "usr_std_bank",
                "country": "AU",
                "kyc_lane": "default_id_bank",
                "kyc_strength": "standard",
            },
            "tok_strong": {
                "valid": True,
                "user_id": "usr_strong_all3",
                "country": "AU",
                "kyc_lane": "strong_id_sms_bank",
                "kyc_strength": "strong",
            },
        }

        bank_state_hash = {"current": ""}

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-bank-v1"'})
            if req.full_url.endswith("/api/v1/verify"):
                body = json.loads(req.data.decode("utf-8"))
                res_obj = dict(verify_payloads[body["token"]])
                res_obj["token_use"] = "callback"
                if bank_state_hash["current"]:
                    res_obj["cb_state_hash"] = bank_state_hash["current"]
                return _FakeResp(res_obj, 200)
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        guard = Pass23Guard(
            Pass23Config(site_key="pk_live_py_bank", secret_key="sk_live_py_bank"),
            opener=fake_opener,
        )

        # 1. default_id_bank satisfies /standard/* but NOT /strong/*
        _, gate_std = guard.evaluate(
            method="GET", path="/standard/home", query_string="", scheme="https",
            host="portal.example.com.au", headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        std_state_cookie = next(
            (v.split(";")[0] for k, v in gate_std[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        bank_state_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in gate_std[1])["location"]).query
        )["cb_state_hash"][0]
        _, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": std_state_cookie},
            body_bytes=b"pass_token=tok_std_bank&next=%2Fstandard%2Fhome",
        )
        self.assertEqual(resp[0], 303)
        std_bank_cookie = dict(resp[1])["set-cookie"].split(";")[0]

        ctx, resp = guard.evaluate(
            method="GET",
            path="/standard/home",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": std_bank_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.lane, "default_id_bank")
        self.assertEqual(ctx.strength, "standard")

        _, resp = guard.evaluate(
            method="GET",
            path="/strong/vault",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": std_bank_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        strong_state_cookie = next(
            (v.split(";")[0] for k, v in resp[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        bank_state_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in resp[1])["location"]).query
        )["cb_state_hash"][0]

        # 2. strong_id_sms_bank satisfies /strong/*
        _, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": strong_state_cookie},
            body_bytes=b"pass_token=tok_strong&next=%2Fstrong%2Fvault",
        )
        self.assertEqual(resp[0], 303)
        strong_cookie = dict(resp[1])["set-cookie"].split(";")[0]

        ctx, resp = guard.evaluate(
            method="GET",
            path="/strong/vault",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": strong_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.lane, "strong_id_sms_bank")
        self.assertEqual(ctx.strength, "strong")

    def test_cross_cdn_geo_spoofing_and_trusted_geo_provider(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_geo",
            "hostname": "shop.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/checkout/*", "methods": ["GET"], "gate_policy": "foreign_only", "unauth_action": "redirect"},
            ],
            "gate_policy": "foreign_only",
            "block_au_vpns": True,
            "fail_open": False,
            "au_vpn_asns": [9009],
        }

        auto_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_geo",
                secret_key="sk_live_py_geo",
                local_only=True,
                fallback_policy=policy,
            )
        )

        # Conflicting CF-IPCountry: AU vs X-Vercel-IP-Country: US must NOT grant domestic_fastpath
        ctx, resp = auto_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "X-Vercel-IP-Country": "US", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        # Forged benign X-23Pass-CF-ASN cannot mask VPN ASN in X-Client-ASN
        ctx, resp = auto_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "X-23Pass-CF-ASN": "1221", "X-Client-ASN": "9009", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        # Explicit trusted_geo_provider="vercel" ignores CF-IPCountry: AU completely
        vercel_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_geo",
                secret_key="sk_live_py_geo",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="vercel",
            )
        )
        ctx, resp = vercel_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        ctx, resp = vercel_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"X-Vercel-IP-Country": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertEqual(ctx.decision, "domestic_fastpath")

        # trusted_geo_provider="none" ignores all geo headers
        bare_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_geo",
                secret_key="sk_live_py_geo",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="none",
            )
        )
        ctx, resp = bare_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "X-Vercel-IP-Country": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

    def test_lite_bank_clamping_strong_lane_and_forwarded_host_safety(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_tiers",
            "hostname": "portal.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/lite/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "lite", "unauth_action": "redirect"},
                {"pattern": "/standard/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "redirect"},
                {"pattern": "/vault/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "strong", "unauth_action": "redirect"},
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "ip_allowlist": ["203.0.113.0/24"],
            "au_vpn_asns": [9009],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_tiers",
                secret_key="sk_live_py_tiers",
                local_only=True,
                fallback_policy=policy,
            )
        )

        # 1. Forged lite_bank cookie attempting to claim strength="standard" is rejected
        forged_lite_bank = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_forged",
                "aud": "portal.example.com.au",
                "country": "AU",
                "lane": "lite_bank",
                "strength": "standard",
                "exp": 4102444800,
            }
        )
        ctx, resp = guard.evaluate(
            method="GET",
            path="/lite/feed",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": forged_lite_bank, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        # 2. Legitimate lite_bank passes /lite/*, fails /standard/*
        valid_lite_bank = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_bank_1",
                "aud": "portal.example.com.au",
                "country": "AU",
                "lane": "lite_bank",
                "strength": "lite",
                "exp": 4102444800,
            }
        )
        ctx, resp = guard.evaluate(
            method="GET",
            path="/lite/feed",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": valid_lite_bank, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.lane, "lite_bank")
        self.assertEqual(ctx.strength, "lite")

        ctx, resp = guard.evaluate(
            method="GET",
            path="/standard/account",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": valid_lite_bank, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        # 3. strong_id_sms_bank satisfies /vault/*
        strong_cookie = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_strong_1",
                "aud": "portal.example.com.au",
                "country": "AU",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "exp": 4102444800,
            }
        )
        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Cookie": strong_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertTrue(ctx.verified)
        self.assertEqual(ctx.strength, "strong")

        # 4. Spoofed X-Forwarded-Host is ignored; matching tenant X-Forwarded-Host is honored
        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={
                "X-Forwarded-Host": "evil.attacker.example",
                "X-Forwarded-Proto": "http",
                "Accept": "text/html",
            },
        )
        self.assertIsNotNone(resp)
        loc = dict(resp[1])["location"]
        return_to = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["return_to"][0]
        self.assertEqual(return_to, "https://portal.example.com.au/vault/keys")

        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="http",
            host="internal-service.run.app",
            headers={
                "X-Forwarded-Host": "portal.example.com.au",
                "X-Forwarded-Proto": "https",
                "Accept": "text/html",
            },
        )
        self.assertIsNotNone(resp)
        loc = dict(resp[1])["location"]
        return_to = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["return_to"][0]
        self.assertEqual(return_to, "https://portal.example.com.au/vault/keys")

        # 5. IP CIDR allowlist rejects spoofed CF-Connecting-IP on unpinned origin, allows real peer_ip
        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"CF-Connecting-IP": "203.0.113.42", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)

        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            peer_ip="203.0.113.42",
            headers={"Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertEqual(ctx.decision, "ip_allowlist")

        # 6. Unicode superscript digits (e.g. '²') in X-Client-ASN or X-23Pass-Probe never crash with ValueError
        ctx_probe, resp_probe = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={
                "X-Client-ASN": "12\u00b23",
                "X-23Pass-Probe": "170000000\u00b2.deadbeef",
                "Accept": "text/html",
            },
        )
        self.assertIsNotNone(resp_probe)
        self.assertEqual(resp_probe[0], 405)
        ctx_pub, resp_pub = guard.evaluate(
            method="GET",
            path="/public",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"X-Client-ASN": "12\u00b23", "Accept": "text/html"},
        )
        self.assertIsNone(resp_pub)
        self.assertIsNotNone(ctx_pub)
        self.assertIsNone(ctx_pub.asn)

    def test_asgi_middleware_blocks_unverified_and_allows_public(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_asgi",
            "hostname": "api.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "json_401"},
            ],
            "gate_policy": "foreign_only",
            "fail_open": False,
        }

        async def downstream(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"ok"})

        app = Pass23ASGIMiddleware(
            downstream,
            Pass23Config(
                site_key="pk_live_asgi",
                secret_key="sk_live_asgi",
                local_only=True,
                fallback_policy=policy,
            ),
        )

        async def run_request(path: str):
            events = []
            scope = {
                "type": "http",
                "method": "GET",
                "path": path,
                "query_string": b"",
                "scheme": "https",
                "headers": [(b"host", b"api.example.com.au"), (b"x-forwarded-host", b"evil.example")],
            }

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg):
                events.append(msg)

            await app(scope, receive, send)
            return events, scope

        pub_events, pub_scope = asyncio.run(run_request("/public"))
        self.assertEqual(pub_events[0]["status"], 200)
        self.assertEqual(pub_scope["pass23"].decision, "unmatched_passthrough")

        admin_events, _ = asyncio.run(run_request("/admin/settings"))
        self.assertEqual(admin_events[0]["status"], 401)
        body = json.loads(admin_events[1]["body"].decode("utf-8"))
        self.assertIn("api.example.com.au", body["verify_url"])
        self.assertNotIn("evil.example", body["verify_url"])

    def test_edge_geo_lookup_and_peer_ip_anti_spoofing(self):
        geo_token = "g1.eyJzayI6InBrX2xpdmVfcHlfZ2VvIn0.py-test-sig-123456"
        policy = {
            "version": 1,
            "site_key": "pk_live_py_edge_geo",
            "hostname": "shop.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/checkout/*", "methods": ["GET"], "gate_policy": "foreign_only", "unauth_action": "redirect"},
            ],
            "gate_policy": "foreign_only",
            "block_au_vpns": True,
            "au_vpn_asns": [9009],
            "geo_token": geo_token,
            "auth_origin": "https://auth.23pass.com.au",
        }
        geo_calls = []

        def fake_opener(req, timeout=2.5):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, headers={"ETag": '"py-geo-v1"'})
            if req.full_url.endswith("/api/v1/geo"):
                payload = json.loads(req.data.decode("utf-8"))
                geo_calls.append((payload.get("prefix"), req.headers.get("Authorization")))
                prefix = payload.get("prefix")
                if prefix == "1.128.42.0/24":
                    return _FakeResp({"prefix": prefix, "country": "AU", "asn": 1221, "is_au_vpn": False})
                if prefix == "45.134.212.0/24":
                    return _FakeResp({"prefix": prefix, "country": "AU", "asn": 9009, "is_au_vpn": True})
                if prefix == "8.8.8.0/24":
                    return _FakeResp({"prefix": prefix, "country": "US", "asn": 15169, "is_au_vpn": False})
                return _FakeResp({"prefix": prefix, "country": "XX", "asn": None, "is_au_vpn": False})
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_edge_geo",
                secret_key="sk_live_py_edge_geo",
            ),
            opener=fake_opener,
        )

        # 1. Bare server attacker forging CF-IPCountry: AU + CF-Connecting-IP: 1.128.42.10 -> peer_ip wins & blocks!
        ctx, resp = guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "X-23Pass-CF-ASN": "1221",
                "CF-Connecting-IP": "1.128.42.10",
                "Accept": "text/html",
            },
            peer_ip="::ffff:8.8.8.8",
        )
        self.assertIsNone(ctx)
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        self.assertEqual(geo_calls, [("8.8.8.0/24", f"Bearer {geo_token}")])

        # 2. Private proxy peer_ip + attacker-prepended X-Forwarded-For -> rightmost public IP hits cache -> blocked!
        ctx, resp = guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={
                "X-Forwarded-For": "1.128.42.10, 8.8.8.99",
                "CF-IPCountry": "AU",
                "Accept": "text/html",
            },
            peer_ip="10.0.0.2",
        )
        self.assertIsNone(ctx)
        self.assertEqual(resp[0], 302)
        self.assertEqual(len(geo_calls), 1)

        # 3. Genuine AU Telstra visitor on bare server passes & caches /24 subnet
        ctx, resp = guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"Accept": "text/html"},
            peer_ip="1.128.42.19",
        )
        self.assertIsNone(resp)
        self.assertEqual(ctx.decision, "domestic_fastpath")
        self.assertEqual(ctx.asn, 1221)
        self.assertEqual(len(geo_calls), 2)

        # Second visitor in same /24 -> cache hit, 0 new network calls
        ctx2, resp2 = guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"Accept": "text/html"},
            peer_ip="1.128.42.200",
        )
        self.assertIsNone(resp2)
        self.assertEqual(ctx2.decision, "domestic_fastpath")
        self.assertEqual(len(geo_calls), 2)

        # 4. Pinned Vercel CDN enriches missing AU VPN ASN and blocks AS9009
        vercel_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_edge_geo",
                secret_key="sk_live_py_edge_geo",
                trusted_geo_provider="vercel",
            ),
            opener=fake_opener,
        )
        ctx_vpn, resp_vpn = vercel_guard.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={
                "X-Vercel-IP-Country": "AU",
                "X-Vercel-Forwarded-For": "45.134.212.7",
                "Accept": "text/html",
            },
        )
        self.assertIsNone(ctx_vpn)
        self.assertEqual(resp_vpn[0], 302)
        self.assertIn("reason=au_vpn", dict(resp_vpn[1])["location"])
        self.assertEqual(len(geo_calls), 3)

    def test_signed_integration_probe_and_forged_fallthrough(self):
        import base64
        import hashlib
        import hmac
        import time

        secret = "sk_live_py_probe_secret_987654"
        site_key = "pk_live_py_probe_site"
        seen_sdk_headers = []

        policy = {
            "version": 1,
            "site_key": site_key,
            "hostname": "pyprobe.example.com.au",
            "status": "active",
            "mode": "monitor",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/admin/*", "methods": [], "unauth_action": "auto"}],
            "gate_policy": "foreign_only",
            "fail_open": False,
        }

        def fake_opener(req, timeout=2.0):
            seen_sdk_headers.append(req.get_header("X-23pass-sdk"))
            return _FakeResp(policy, headers={"ETag": '"py-etag-1"'})

        guard = Pass23Guard(
            Pass23Config(site_key=site_key, secret_key=secret),
            opener=fake_opener,
        )

        ts = int(time.time())
        nonce = "py_probe_nonce_1234567890"
        good_sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode("utf-8"), f"23pass-probe:v1:req:{ts}:{nonce}".encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        bad_sig = base64.urlsafe_b64encode(
            hmac.new(b"wrong_secret", f"23pass-probe:v1:req:{ts}:{nonce}".encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")

        # Forged probe on GET falls through to normal 405 (POST required) callback handling
        ctx_bad, resp_bad = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="pyprobe.example.com.au",
            headers={"X-23Pass-Probe": f"v1.{ts}.{nonce}.{bad_sig}"},
        )
        self.assertIsNone(ctx_bad)
        self.assertIsNotNone(resp_bad)
        self.assertEqual(resp_bad[0], 405)
        self.assertEqual(seen_sdk_headers[0], "pass23-python/2.6.0")

        # Valid probe returns 200 with HMAC proof
        ctx_ok, resp_ok = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="pyprobe.example.com.au",
            headers={"X-23Pass-Probe": f"v1.{ts}.{nonce}.{good_sig}"},
        )
        self.assertIsNone(ctx_ok)
        self.assertIsNotNone(resp_ok)
        self.assertEqual(resp_ok[0], 200)
        body = json.loads(resp_ok[2].decode("utf-8"))
        self.assertTrue(body["ok"])
        self.assertEqual(body["sdk"], "pass23-python")
        self.assertEqual(body["site_key"], site_key)
        self.assertEqual(body["mode"], "monitor")
        self.assertEqual(body["policy_etag"], '"py-etag-1"')
        self.assertTrue(body["policy_synced"])
        expected_proof = base64.urlsafe_b64encode(
            hmac.new(
                secret.encode("utf-8"),
                f'23pass-probe:v1:res:{ts}:{nonce}:{site_key}:monitor:"py-etag-1"'.encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii").rstrip("=")
        self.assertEqual(body["proof"], expected_proof)

    def test_header_token_and_bearer_verification_with_geojump_revocation(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_hdr",
            "hostname": "api.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/api/*", "methods": ["GET", "POST"], "gate_policy": "all_traffic", "min_identity_strength": "standard"},
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "au_vpn_asns": [9009],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_hdr",
                secret_key="sk_live_py_hdr_secret",
                local_only=True,
                fallback_policy=policy,
            )
        )
        token = guard._sign_cookie(
            {
                "sub": "usr_py_api",
                "aud": "api.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": 4102444800,
            }
        )
        ctx_hdr, resp_hdr = guard.evaluate(
            method="GET",
            path="/api/orders",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={"X-23Pass-Token": token, "CF-IPCountry": "AU"},
        )
        self.assertIsNone(resp_hdr)
        self.assertIsNotNone(ctx_hdr)
        self.assertEqual(ctx_hdr.decision, "verified_token")
        self.assertEqual(ctx_hdr.user_id, "usr_py_api")

        ctx_bearer, resp_bearer = guard.evaluate(
            method="GET",
            path="/api/orders",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={"Authorization": f"Bearer {token}", "CF-IPCountry": "AU"},
        )
        self.assertIsNone(resp_bearer)
        self.assertEqual(ctx_bearer.decision, "verified_token")

        ctx_jump, resp_jump = guard.evaluate(
            method="GET",
            path="/api/orders",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={"X-23Pass-Token": token, "CF-IPCountry": "US"},
        )
        self.assertIsNone(ctx_jump)
        self.assertIsNotNone(resp_jump)
        self.assertEqual(resp_jump[0], 401)

    def test_revoked_users_policy_rejects_and_expires_session_cookie(self) -> None:
        policy = {
            "version": 1,
            "site_key": "pk_live_py_rev",
            "hostname": "api.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/vault/*", "methods": ["GET"], "gate_policy": "all_traffic", "min_identity_strength": "lite"},
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "lite",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "au_vpn_asns": [9009],
            "revoked_users": {"usr_py_revoked": 1765810000},
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_rev",
                secret_key="sk_live_py_rev_secret",
                local_only=True,
                fallback_policy=policy,
            )
        )
        revoked_cookie = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_py_revoked",
                "aud": "api.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "lite_sms",
                "strength": "lite",
                "iat": 1765809990,
                "exp": 4102444800,
            }
        )
        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/docs",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={"Cookie": revoked_cookie, "Accept": "text/html", "CF-IPCountry": "AU"},
        )
        self.assertIsNone(ctx)
        self.assertIsNotNone(resp)
        self.assertEqual(resp[0], 302)
        set_cookies = [v for k, v in resp[1] if k.lower() == "set-cookie"]
        self.assertTrue(any("__Host-23pass_session=;" in c and "Max-Age=0" in c for c in set_cookies))

        active_cookie = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_py_other",
                "aud": "api.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "lite_sms",
                "strength": "lite",
                "iat": 1765809990,
                "exp": 4102444800,
            }
        )
        ctx_ok, resp_ok = guard.evaluate(
            method="GET",
            path="/vault/docs",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={"Cookie": active_cookie, "Accept": "text/html", "CF-IPCountry": "AU"},
        )
        self.assertIsNone(resp_ok)
        self.assertIsNotNone(ctx_ok)
        self.assertTrue(ctx_ok.verified)
        self.assertEqual(ctx_ok.user_id, "usr_py_other")

    def test_route_guard_min_age_presets_custom_exemptions_and_monotonic_scopes(self) -> None:
        policy = {
            "version": 1,
            "site_key": "pk_live_py_age",
            "hostname": "cellars.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/shop/*", "methods": ["GET"], "unauth_action": "auto"},
                {"pattern": "/vip/*", "methods": ["GET"], "min_age": 25, "unauth_action": "json_401"},
                {"pattern": "/public/*", "methods": ["GET"], "min_age": None, "unauth_action": "auto"},
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "lite",
            "min_age": 18,
            "age_require_id": True,
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_age",
                secret_key="sk_live_py_age_secret",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )

        # 1. Clean AU residential visitor CANNOT bypass site-default 18+ route via domestic_fastpath
        ctx_au, resp_au = guard.evaluate(
            method="GET",
            path="/shop/wines",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(ctx_au)
        self.assertIsNotNone(resp_au)
        self.assertEqual(resp_au[0], 302)
        loc = dict(resp_au[1]).get("location", "")
        self.assertIn("reason=scope_required", loc)
        self.assertIn("age%3A18%2B", loc)

        # 2. Explicit per-route min_age=None exemption allows AU domestic_fastpath
        ctx_pub, resp_pub = guard.evaluate(
            method="GET",
            path="/public/info",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp_pub)
        self.assertIsNotNone(ctx_pub)
        self.assertEqual(ctx_pub.decision, "domestic_fastpath")

        # 3. Signed cookie with age:18+ passes /shop/* (18+) but gets 403 required_min_age=25 on /vip/*
        cookie_18 = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_py_18",
                "aud": "cellars.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human", "age:16+", "age:18+"],
                "exp": 4102444800,
            }
        )
        ctx_shop, resp_shop = guard.evaluate(
            method="GET",
            path="/shop/wines",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"Cookie": cookie_18, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp_shop)
        self.assertTrue(ctx_shop.verified)
        self.assertIn("age:18+", ctx_shop.scopes)

        ctx_vip_18, resp_vip_18 = guard.evaluate(
            method="GET",
            path="/vip/lounge",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"Cookie": cookie_18, "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_vip_18)
        self.assertIsNotNone(resp_vip_18)
        self.assertEqual(resp_vip_18[0], 401)
        vip_body = json.loads(resp_vip_18[2].decode("utf-8"))
        self.assertEqual(vip_body["error"], "23pass_scope_required")
        self.assertEqual(vip_body["required_min_age"], 25)
        self.assertEqual(vip_body["missing_scopes"], ["age:25+"])

        # 4. Monotonic satisfaction: cookie carrying only age:25+ passes BOTH /shop/* (18+) and /vip/* (25+)
        cookie_25 = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_py_25",
                "aud": "cellars.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human", "age:25+"],
                "exp": 4102444800,
            }
        )
        ctx_shop_25, resp_shop_25 = guard.evaluate(
            method="GET",
            path="/shop/wines",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"Cookie": cookie_25, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp_shop_25)
        self.assertTrue(ctx_shop_25.verified)

        ctx_vip_25, resp_vip_25 = guard.evaluate(
            method="GET",
            path="/vip/lounge",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"Cookie": cookie_25, "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(resp_vip_25)
        self.assertTrue(ctx_vip_25.verified)
        self.assertIn("age:25+", ctx_vip_25.scopes)

        # 5. Lite + no-ID age check (`age_require_id=False`, `min_identity_strength="lite"`, `min_age=18`)
        # requires `age_declared:18+`, accepts Lite declared cookie, and declared cookie NEVER satisfies +ID `age:18+`
        lite_decl_policy = {
            "version": 1,
            "site_key": "pk_live_py_age_lite",
            "hostname": "pub.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_all",
            "protected_routes": [],
            "gate_policy": "foreign_only",
            "min_identity_strength": "lite",
            "min_age": 18,
            "age_require_id": False,
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
        }
        lite_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_age_lite",
                secret_key="sk_live_py_age_lite_secret",
                local_only=True,
                fallback_policy=lite_decl_policy,
            )
        )
        _, resp_lite_anon = lite_guard.evaluate(
            method="GET",
            path="/drinks",
            query_string="",
            scheme="https",
            host="pub.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(resp_lite_anon)
        self.assertIn("age_declared%3A18%2B", dict(resp_lite_anon[1]).get("location", ""))

        lite_decl_cookie = "__Host-23pass_session=" + lite_guard._sign_cookie(
            {
                "sub": "usr_py_lite_decl",
                "aud": "pub.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "lite_sms",
                "strength": "lite",
                "scopes": ["au_human", "age_declared:18+"],
                "exp": 4102444800,
            }
        )
        ctx_lite_ok, resp_lite_ok = lite_guard.evaluate(
            method="GET",
            path="/drinks",
            query_string="",
            scheme="https",
            host="pub.example.com.au",
            headers={"Cookie": lite_decl_cookie, "CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(resp_lite_ok)
        self.assertTrue(ctx_lite_ok.verified)

        # Declared age cookie on +ID site MUST be rejected
        decl_on_id_cookie = "__Host-23pass_session=" + guard._sign_cookie(
            {
                "sub": "usr_py_decl_on_id",
                "aud": "cellars.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human", "age_declared:25+"],
                "exp": 4102444800,
            }
        )
        ctx_decl_blocked, resp_decl_blocked = guard.evaluate(
            method="GET",
            path="/shop/wines",
            query_string="",
            scheme="https",
            host="cellars.example.com.au",
            headers={"Cookie": decl_on_id_cookie, "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_decl_blocked)
        self.assertIsNotNone(resp_decl_blocked)
        self.assertEqual(resp_decl_blocked[0], 401)
        self.assertEqual(json.loads(resp_decl_blocked[2].decode("utf-8"))["missing_scopes"], ["age:18+"])

    def test_break_glass_id_and_unverified_session_caps_route_scoping_and_revocation(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_bg",
            "hostname": "ops.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "strong", "unauth_action": "json_401"},
                {"pattern": "/billing/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "json_401"},
                {"pattern": "/alcohol/*", "methods": [], "gate_policy": "foreign_only", "min_identity_strength": "standard", "required_scopes": ["age:18+"], "unauth_action": "json_401"},
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
        }

        def fake_opener(req, timeout=3.0):
            body = json.loads(req.data.decode("utf-8"))
            tok = body.get("token", "")
            if tok == "tok_bg_id":
                payload = {
                    "valid": True,
                    "user_id": "pass:bgp_py_1",
                    "country": "US",
                    "kyc_verified": True,
                    "kyc_lane": "break_glass_id",
                    "kyc_strength": "standard",
                    "scopes": ["au_human", "age:18+"],
                    "session_max_age": 1800,
                    "allowed_routes": ["/admin/*"],
                    "break_glass_code": "BG-PYID-1234",
                    "token_use": "callback",
                    "jti": "jti_bg_id_1",
                }
            else:
                payload = {
                    "valid": True,
                    "user_id": "pass:bgp_py_2",
                    "country": "US",
                    "kyc_verified": False,
                    "kyc_lane": "break_glass_unverified",
                    "session_max_age": 900,
                    "allowed_routes": ["/*"],
                    "break_glass_code": "BG-PYNO-5678",
                    "token_use": "callback",
                    "jti": "jti_bg_no_1",
                }
            return _FakeResp(payload, 200)

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_bg",
                secret_key="sk_live_py_bg_secret",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )

        # 1. ID-checked break-glass callback seals short 1800s cookie (NOT 30 days)
        _, cb_id = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "US"},
            body_bytes=b"pass_token=tok_bg_id&next=%2Fadmin%2Fconsole",
        )
        self.assertIsNotNone(cb_id)
        self.assertEqual(cb_id[0], 303)
        set_cookie_id = dict((k.lower(), v) for k, v in cb_id[1])["set-cookie"]
        self.assertIn("Max-Age=1800", set_cookie_id)
        cookie_id = set_cookie_id.split(";", 1)[0]

        # Allowed on /admin/console (even strong + all_traffic)
        ctx_admin, resp_admin = guard.evaluate(
            method="GET",
            path="/admin/console",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Cookie": cookie_id, "CF-IPCountry": "US", "Accept": "application/json"},
        )
        self.assertIsNone(resp_admin)
        self.assertTrue(ctx_admin.verified)
        self.assertEqual(ctx_admin.decision, "break_glass_id")
        self.assertEqual(ctx_admin.break_glass_code, "BG-PYID-1234")

        # Denied on /billing/invoices (outside allowed_routes)
        ctx_bill, resp_bill = guard.evaluate(
            method="GET",
            path="/billing/invoices",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Cookie": cookie_id, "CF-IPCountry": "US", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_bill)
        self.assertEqual(resp_bill[0], 401)

        # 2. No-ID break-glass unlocks /admin/console (verified=False) but NEVER bypasses /alcohol/* (age:18+)
        _, cb_noid = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "US"},
            body_bytes=b"pass_token=tok_bg_noid&next=%2Fadmin%2Fconsole",
        )
        set_cookie_noid = dict((k.lower(), v) for k, v in cb_noid[1])["set-cookie"]
        self.assertIn("Max-Age=900", set_cookie_noid)
        cookie_noid = set_cookie_noid.split(";", 1)[0]

        ctx_noid_admin, resp_noid_admin = guard.evaluate(
            method="GET",
            path="/admin/console",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Cookie": cookie_noid, "CF-IPCountry": "US", "Accept": "application/json"},
        )
        self.assertIsNone(resp_noid_admin)
        self.assertFalse(ctx_noid_admin.verified)
        self.assertEqual(ctx_noid_admin.decision, "break_glass_unverified")

        ctx_noid_age, resp_noid_age = guard.evaluate(
            method="GET",
            path="/alcohol/wines",
            query_string="",
            scheme="https",
            host="ops.example.com.au",
            headers={"Cookie": cookie_noid, "CF-IPCountry": "US", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_noid_age)
        self.assertEqual(resp_noid_age[0], 401)

    def test_rejects_unprefixed_dev_cookie_in_https_prod(self):
        policy = {
            "hostname": "bank.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "bypass_paths": [],
            "ip_allowlist": [],
            "au_vpn_asns": [9009],
            "protected_routes": [
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "auto"}
            ],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_dev_gate_py",
                secret_key="sk_live_dev_gate_py_secret",
                local_only=True,
                allow_insecure_local_cookie=False,
                trusted_geo_provider="cloudflare",
                fallback_policy=policy,
            )
        )
        import time

        now = int(time.time())
        sealed = guard._sign_cookie(
            {
                "sub": "usr-tossed-py",
                "aud": "bank.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "iat": now,
                "exp": now + 3600,
            }
        )

        # Unprefixed 23pass_session MUST be ignored on HTTPS production requests
        ctx_tossed, resp_tossed = guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="https",
            host="bank.example.com.au",
            headers={"Cookie": f"23pass_session={sealed}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_tossed)
        self.assertEqual(resp_tossed[0], 401)

        # Properly prefixed __Host-23pass_session IS accepted on HTTPS production requests
        ctx_host, resp_host = guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="https",
            host="bank.example.com.au",
            headers={"Cookie": f"__Host-23pass_session={sealed}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(resp_host)
        self.assertTrue(ctx_host.verified)

        # Non-local production tenant (`bank.example.com.au`) rejects unprefixed `23pass_session`
        # even if internal proxy forwards `http://localhost:8000` unless allow_insecure_local_cookie=True
        ctx_downgraded, resp_downgraded = guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="http",
            host="localhost:8000",
            headers={"Cookie": f"23pass_session={sealed}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_downgraded)
        self.assertEqual(resp_downgraded[0], 401)

        # Explicit allow_insecure_local_cookie=True accepts 23pass_session on http://localhost
        local_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_dev_gate_py",
                secret_key="sk_live_dev_gate_py_secret",
                local_only=True,
                allow_insecure_local_cookie=True,
                trusted_geo_provider="cloudflare",
                fallback_policy=policy,
            )
        )
        ctx_local, resp_local = local_guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="http",
            host="localhost:8000",
            headers={"Cookie": f"23pass_session={sealed}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(resp_local)
        self.assertTrue(ctx_local.verified)

    def test_zero_session_ttl_days_issues_non_persistent_step_up_cookie(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_zero",
            "hostname": "transfers.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/transfers/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "strong", "unauth_action": "auto"},
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "strong",
            "session_ttl_days": 0,
            "block_au_vpns": True,
            "fail_open": False,
        }

        active_cb_hash = {"val": ""}

        def fake_opener(req, timeout=3.0):
            return _FakeResp(
                {
                    "valid": True,
                    "user_id": "usr_py_wire_1",
                    "country": "AU",
                    "kyc_verified": True,
                    "kyc_lane": "strong_id_sms_bank",
                    "kyc_strength": "strong",
                    "token_use": "callback",
                    "cb_state_hash": active_cb_hash["val"],
                    "jti": "jti_py_zero_1",
                },
                200,
            )

        # 1. Policy session_ttl_days=0 -> non-persistent session cookie (no Max-Age) with 900s exp
        guard_default = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_zero",
                secret_key="sk_live_py_zero_secret",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )
        _, gate_zero = guard_default.evaluate(
            method="GET", path="/transfers/new", query_string="", scheme="https",
            host="transfers.example.com.au", headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        zero_state_cookie = next(
            (v.split(";")[0] for k, v in gate_zero[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        zero_loc = dict((k.lower(), v) for k, v in gate_zero[1])["location"]
        active_cb_hash["val"] = urllib.parse.parse_qs(urllib.parse.urlparse(zero_loc).query)["cb_state_hash"][0]
        now_before = int(time.time())
        _, cb_default = guard_default.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="transfers.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": zero_state_cookie},
            body_bytes=b"pass_token=tok_py_zero&next=%2Ftransfers%2Fnew",
        )
        self.assertIsNotNone(cb_default)
        self.assertEqual(cb_default[0], 303)
        set_cookie = dict((k.lower(), v) for k, v in cb_default[1])["set-cookie"]
        self.assertRegex(set_cookie, r"__Host-23pass_session=v[34]py\.")
        self.assertNotIn("Max-Age=", set_cookie)
        raw_val = set_cookie.split(";", 1)[0].split("=", 1)[1]
        claims = guard_default._verify_cookie(raw_val, "transfers.example.com.au")
        self.assertIsNotNone(claims)
        self.assertGreaterEqual(claims["exp"] - now_before, 895)
        self.assertLessEqual(claims["exp"] - now_before, 905)

        # 2. Explicit config session_days=0 overrides 30-day policy (no Python falsy `0 or 30` bug!) + custom 300s step-up TTL
        policy_30 = dict(policy, session_ttl_days=30)
        guard_custom = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_zero",
                secret_key="sk_live_py_zero_secret",
                session_days=0,
                action_session_ttl_seconds=300,
                local_only=True,
                fallback_policy=policy_30,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )
        _, gate_custom = guard_custom.evaluate(
            method="GET", path="/transfers/new", query_string="", scheme="https",
            host="transfers.example.com.au", headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        custom_state_cookie = next(
            (v.split(";")[0] for k, v in gate_custom[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        custom_loc = dict((k.lower(), v) for k, v in gate_custom[1])["location"]
        active_cb_hash["val"] = urllib.parse.parse_qs(urllib.parse.urlparse(custom_loc).query)["cb_state_hash"][0]
        now_custom = int(time.time())
        _, cb_custom = guard_custom.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="transfers.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": custom_state_cookie},
            body_bytes=b"pass_token=tok_py_zero&next=%2Ftransfers%2Fnew",
        )
        set_cookie_custom = dict((k.lower(), v) for k, v in cb_custom[1])["set-cookie"]
        self.assertNotIn("Max-Age=", set_cookie_custom)
        raw_custom = set_cookie_custom.split(";", 1)[0].split("=", 1)[1]
        claims_custom = guard_custom._verify_cookie(raw_custom, "transfers.example.com.au")
        self.assertIsNotNone(claims_custom)
        self.assertGreaterEqual(claims_custom["exp"] - now_custom, 295)
        self.assertLessEqual(claims_custom["exp"] - now_custom, 305)

    def test_security_canonicalization_globs_and_bypass_traversal(self):
        # Leading // collapse, matrix params stripping, and case-insensitive protected routes
        self.assertEqual(canonicalize_pathname("//admin"), "/admin")
        self.assertEqual(canonicalize_pathname("/admin;v=1/users;role=a"), "/admin/users")

        policy = {
            "version": 1,
            "site_key": "pk_live_sec_py",
            "hostname": "sec.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/api/**/admin", "methods": [], "gate_policy": "all_traffic", "unauth_action": "auto"},
                {"pattern": "/users/*/settings", "methods": [], "gate_policy": "all_traffic", "unauth_action": "auto"},
            ],
            "bypass_paths": ["/api/public/admin"],
            "gate_policy": "all_traffic",
            "fail_open": False,
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_sec_py",
                secret_key="sk_live_sec_py_secret_key",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            )
        )
        # Double-star mid-path and case-insensitive protected route match
        for raw_p in ("/api/admin", "/api/v1/v2/ADMIN", "//api/v1;foo=1/admin", "/Users/42/Settings"):
            ctx, resp = guard.evaluate(
                method="GET",
                path=raw_p,
                query_string="",
                scheme="https",
                host="sec.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            )
            self.assertIsNone(ctx, f"Expected deny on {raw_p}")
            self.assertEqual(resp[0], 401, f"Expected 401 on {raw_p}")

        # Exact clean bypass path succeeds
        ctx_ok, resp_ok = guard.evaluate(
            method="GET",
            path="/api/public/admin",
            query_string="",
            scheme="https",
            host="sec.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(resp_ok)
        self.assertEqual(ctx_ok.decision, "bypass_path")

        # Raw traversal/encoded bypass attempt MUST NOT match bypass_paths
        for tricky in ("/api/private/../public/admin", "/api/public%2fadmin", "/api/PUBLIC/admin"):
            ctx_b, resp_b = guard.evaluate(
                method="GET",
                path=tricky,
                query_string="",
                scheme="https",
                host="sec.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            )
            self.assertIsNone(ctx_b, f"Bypass traversal must be denied: {tricky}")
            self.assertEqual(resp_b[0], 401)

    def test_security_hardware_key_enforcement_and_callback_replay(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_hwk_py",
            "hostname": "vault.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {
                    "pattern": "/vault/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "require_hardware_key": True,
                    "unauth_action": "auto",
                },
            ],
            "gate_policy": "all_traffic",
            "fail_open": False,
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_hwk_py",
                secret_key="sk_live_hwk_py_secret_key",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            )
        )
        now = int(time.time())
        no_hwk_tok = guard._sign_cookie(
            {
                "sub": "usr_no_hwk",
                "aud": "vault.example.com.au",
                "country": "AU",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        ctx_no, resp_no = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="vault.example.com.au",
            headers={"Authorization": f"Bearer {no_hwk_tok}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_no)
        self.assertEqual(resp_no[0], 401)
        body_no = json.loads(resp_no[2].decode("utf-8"))
        self.assertEqual(body_no["error"], "23pass_hardware_key_required")
        self.assertTrue(body_no["require_hardware_key"])
        self.assertIn("require_hwk=1", body_no["verify_url"])

        # Token with token_use=callback is rejected even if hwk=True
        cb_tok = guard._sign_cookie(
            {
                "sub": "usr_cb",
                "aud": "vault.example.com.au",
                "country": "AU",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "hwk": True,
                "token_use": "callback",
                "iat": now,
                "exp": now + 3600,
            }
        )
        ctx_cb, resp_cb = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="vault.example.com.au",
            headers={"Authorization": f"Bearer {cb_tok}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_cb)
        self.assertEqual(resp_cb[0], 401)

        # Session with hwk=True succeeds
        hwk_tok = guard._sign_cookie(
            {
                "sub": "usr_hwk",
                "aud": "vault.example.com.au",
                "country": "AU",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "hwk": True,
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        ctx_ok, resp_ok = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="vault.example.com.au",
            headers={"Authorization": f"Bearer {hwk_tok}", "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(resp_ok)
        self.assertTrue(ctx_ok.verified)
        self.assertTrue(ctx_ok.hardware_key_verified)

    def test_security_next_sanitization_asgi_websocket_body_cap_and_clear_cookies(self):
        import asyncio
        import io
        from pass23 import Pass23ASGIMiddleware, Pass23WSGIMiddleware

        policy = {
            "version": 1,
            "site_key": "pk_live_mw_sec",
            "hostname": "mw.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/ws/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "auto"},
                {"pattern": "/revoked/*", "methods": [], "gate_policy": "foreign_only", "unauth_action": "auto"},
            ],
            "revoked_users": {"usr_revoked": int(time.time()) + 60},
            "gate_policy": "foreign_only",
            "fail_open": False,
        }

        mw_cb_hash = {"val": ""}

        def fake_opener(req, timeout=3.0):
            return _FakeResp(
                {
                    "valid": True,
                    "user_id": "usr_next",
                    "country": "AU",
                    "kyc_verified": True,
                    "kyc_lane": "default_id_sms",
                    "kyc_strength": "standard",
                    "hardware_key_verified": True,
                    "token_use": "callback",
                    "cb_state_hash": mw_cb_hash["val"],
                },
                200,
            )

        cfg = Pass23Config(
            site_key="pk_live_mw_sec",
            secret_key="sk_live_mw_sec_secret_key",
            local_only=True,
            fallback_policy=policy,
            trusted_geo_provider="cloudflare",
            geo_lookup=False,
        )

        # Open redirect /\\evil.com and CRLF in next are sanitized to "/"
        guard = Pass23Guard(cfg, opener=fake_opener)
        _, gate_mw = guard.evaluate(
            method="GET", path="/ws/chat", query_string="", scheme="https",
            host="mw.example.com.au", headers={"CF-IPCountry": "US", "Accept": "text/html"},
        )
        mw_state_cookie = next(
            (v.split(";")[0] for k, v in gate_mw[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        mw_loc = dict((k.lower(), v) for k, v in gate_mw[1])["location"]
        mw_cb_hash["val"] = urllib.parse.parse_qs(urllib.parse.urlparse(mw_loc).query)["cb_state_hash"][0]
        _, cb_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="mw.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "CF-IPCountry": "AU",
                "Cookie": mw_state_cookie,
            },
            body_bytes=b"pass_token=tok_1&next=%2F%5Cevil.com",
        )
        self.assertEqual(dict((k.lower(), v) for k, v in cb_resp[1])["location"], "/")

        # ASGI WebSocket blocked with close code 4401
        ws_called = False
        ws_sent = []

        async def dummy_app(scope, receive, send):
            nonlocal ws_called
            ws_called = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        asgi = Pass23ASGIMiddleware(dummy_app, cfg, opener=fake_opener)

        async def _run_asgi_checks():
            async def dummy_recv():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def ws_send(msg):
                ws_sent.append(msg)

            await asgi(
                {
                    "type": "websocket",
                    "scheme": "wss",
                    "path": "/ws/live",
                    "query_string": b"",
                    "headers": [(b"host", b"mw.example.com.au"), (b"cf-ipcountry", b"US")],
                },
                dummy_recv,
                ws_send,
            )
            self.assertFalse(ws_called)
            self.assertEqual(ws_sent, [{"type": "websocket.close", "code": 4401}])

            # Oversized callback POST (>64KB) -> 413 even on non-canonical //__23pass/callback
            sent_413 = []

            async def big_recv():
                return {"type": "http.request", "body": b"a" * 70000, "more_body": False}

            async def send_413(msg):
                sent_413.append(msg)

            await asgi(
                {
                    "type": "http",
                    "method": "POST",
                    "scheme": "https",
                    "path": "//__23pass/callback",
                    "query_string": b"",
                    "headers": [(b"host", b"mw.example.com.au")],
                },
                big_recv,
                send_413,
            )
            self.assertEqual(sent_413[0]["status"], 413)

            # Revoked cookie clear header propagated on allow response (AU domestic fastpath)
            now = int(time.time())
            rev_cookie = asgi.guard._sign_cookie(
                {
                    "sub": "usr_revoked",
                    "aud": "mw.example.com.au",
                    "country": "AU",
                    "lane": "default_id_sms",
                    "strength": "standard",
                    "iat": now,
                    "exp": now + 3600,
                }
            )
            sent_clear = []

            async def send_clear(msg):
                sent_clear.append(msg)

            await asgi(
                {
                    "type": "http",
                    "method": "GET",
                    "scheme": "https",
                    "path": "/revoked/page",
                    "query_string": b"",
                    "headers": [
                        (b"host", b"mw.example.com.au"),
                        (b"cf-ipcountry", b"AU"),
                        (b"cookie", f"__Host-23pass_session={rev_cookie}".encode("latin1")),
                    ],
                },
                dummy_recv,
                send_clear,
            )
            self.assertTrue(ws_called)
            start_hdrs = [k.lower() for k, _ in sent_clear[0]["headers"]]
            self.assertIn(b"set-cookie", start_hdrs)

        asyncio.run(_run_asgi_checks())

        # WSGI oversized callback POST -> 413
        wsgi_statuses = []

        def wsgi_app(environ, start_response):
            start_response("200 OK", [("content-type", "text/plain")])
            return [b"ok"]

        wsgi = Pass23WSGIMiddleware(wsgi_app, cfg, opener=fake_opener)
        wsgi(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/__23pass/callback",
                "QUERY_STRING": "",
                "wsgi.url_scheme": "https",
                "HTTP_HOST": "mw.example.com.au",
                "CONTENT_LENGTH": "70000",
                "wsgi.input": io.BytesIO(b"x" * 70000),
            },
            lambda st, hdrs, exc=None: wsgi_statuses.append((st, hdrs)),
        )
        self.assertTrue(wsgi_statuses[0][0].startswith("413"))

    def test_asgi_wsgi_callback_body_cap_and_edge_geo_negative_cache(self):
        import threading

        policy = {
            "version": 1,
            "site_key": "pk_live_py_scale",
            "hostname": "api.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/admin/*", "methods": [], "gate_policy": "foreign_only"}],
            "gate_policy": "foreign_only",
            "fail_open": False,
            "geo_token": "g1.eyJzayI6InBrX2xpdmVfcHlfc2NhbGUifQ.sig-1234567890",
            "auth_origin": "https://auth.23pass.com.au",
        }

        # 1. ASGI rejects oversized (> 64 KiB) callback POST body with 413 and runs evaluate off event-loop thread
        eval_threads = []

        async def downstream(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        asgi_app = Pass23ASGIMiddleware(
            downstream,
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
                local_only=True,
                fallback_policy=policy,
            ),
        )
        orig_eval = asgi_app.guard.evaluate

        def tracked_eval(**kwargs):
            eval_threads.append(threading.get_ident())
            return orig_eval(**kwargs)

        asgi_app.guard.evaluate = tracked_eval  # type: ignore[method-assign]

        async def run_asgi(path: str, method: str = "GET", body: bytes = b""):
            events = []
            scope = {
                "type": "http",
                "method": method,
                "path": path,
                "query_string": b"",
                "scheme": "https",
                "headers": [(b"host", b"api.example.com.au")],
            }
            sent_body = False

            async def receive():
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg):
                events.append(msg)

            await asgi_app(scope, receive, send)
            return events

        main_tid = threading.get_ident()
        ok_events = asyncio.run(run_asgi("/public"))
        self.assertEqual(ok_events[0]["status"], 200)
        self.assertEqual(len(eval_threads), 1)
        self.assertNotEqual(eval_threads[0], main_tid)

        oversized_events = asyncio.run(run_asgi("/__23pass/callback", method="POST", body=b"x" * (65 * 1024)))
        self.assertEqual(oversized_events[0]["status"], 413)

        # 2. WSGI also rejects > 64 KiB callback POST with 413
        wsgi_app = Pass23WSGIMiddleware(
            lambda environ, start_response: [b"ok"],
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
                local_only=True,
                fallback_policy=policy,
            ),
        )
        captured_status = []
        wsgi_body = list(
            wsgi_app(
                {
                    "REQUEST_METHOD": "POST",
                    "PATH_INFO": "/__23pass/callback",
                    "QUERY_STRING": "",
                    "wsgi.url_scheme": "https",
                    "HTTP_HOST": "api.example.com.au",
                    "CONTENT_LENGTH": str(70 * 1024),
                },
                lambda status, headers: captured_status.append(status),
            )
        )
        self.assertTrue(captured_status[0].startswith("413"))
        self.assertIn(b"callback_payload_too_large", wsgi_body[0])

        # 3. Edge Geo negative caching + policy sync failure backoff
        geo_attempts = 0
        policy_attempts = 0

        def failing_opener(req, timeout=2.5):
            nonlocal geo_attempts, policy_attempts
            if req.full_url.endswith("/api/v1/policy"):
                policy_attempts += 1
                raise OSError("upstream down")
            if req.full_url.endswith("/api/v1/geo"):
                geo_attempts += 1
                raise OSError("geo outage")
            raise AssertionError(req.full_url)

        guard_backoff = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
            ),
            opener=failing_opener,
        )
        guard_backoff.sync_policy()
        guard_backoff.sync_policy()  # suppressed by failure backoff!
        self.assertEqual(policy_attempts, 1)

        guard_geo = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
                local_only=False,
                fallback_policy=policy,
            ),
            opener=failing_opener,
        )
        self.assertIsNone(guard_geo._lookup_edge_geo("203.0.113.0/24", policy))
        self.assertIsNone(guard_geo._lookup_edge_geo("203.0.113.0/24", policy))
        self.assertEqual(geo_attempts, 1)

        # 4. Edge X-23Pass-CF-AU-VPN header and opt-in fail_closed_on_geo_lookup_error
        cf_policy = {
            **policy,
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/banking/*", "methods": [], "gate_policy": "foreign_only"}],
            "gate_policy": "foreign_only",
            "block_au_vpns": True,
            "fail_open": False,
            "geo_token": "g1.py.test",
            "au_vpn_asns": [9009],
        }
        guard_cf = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
                trusted_geo_provider="cloudflare",
                trust_23pass_worker_headers=True,
                fallback_policy=cf_policy,
            ),
            opener=failing_opener,
        )
        ctx_vpn, resp_vpn = guard_cf.evaluate(
            method="GET",
            path="/banking/accounts",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={
                "accept": "text/html",
                "cf-ipcountry": "AU",
                "cf-connecting-ip": "103.216.220.102",
                "x-23pass-cf-au-vpn": "1",
            },
        )
        self.assertIsNone(ctx_vpn)
        self.assertIsNotNone(resp_vpn)
        self.assertEqual(resp_vpn[0], 302)
        self.assertIn("reason=au_vpn", dict(resp_vpn[1])["location"])

        guard_cf_strict = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_scale",
                secret_key="sk_live_py_scale",
                trusted_geo_provider="cloudflare",
                fail_closed_on_geo_lookup_error=True,
                fallback_policy=cf_policy,
            ),
            opener=failing_opener,
        )
        ctx_fc, resp_fc = guard_cf_strict.evaluate(
            method="GET",
            path="/banking/accounts",
            query_string="",
            scheme="https",
            host="api.example.com.au",
            headers={
                "accept": "text/html",
                "cf-ipcountry": "AU",
                "cf-connecting-ip": "1.128.0.1",
            },
        )
        self.assertIsNone(ctx_fc)
        self.assertIsNotNone(resp_fc)
        self.assertEqual(resp_fc[0], 302)
        self.assertIn("reason=geo_unverified", dict(resp_fc[1])["location"])

    def test_security_pass_asgi_raw_path_duplicate_headers_asn_spoof_and_auto_fail_closed(self):
        import asyncio
        import json

        geo_calls = []

        class _GeoResp:
            status = 200

            def __init__(self, payload: bytes):
                self._payload = payload

            def read(self, _n: int = -1) -> bytes:
                return self._payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def mock_opener(req, timeout=5):
            if "/api/v1/geo" in req.full_url:
                geo_calls.append(req.full_url)
                return _GeoResp(json.dumps({"country": "AU", "asn": 212238, "is_au_vpn": True}).encode("utf-8"))
            raise RuntimeError("unexpected")

        policy = {
            "version": 1,
            "site_key": "pk_live_py_secpass",
            "hostname": "bank.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/banking/*", "methods": [], "gate_policy": "foreign_only", "unauth_action": "auto"}
            ],
            "bypass_paths": ["/banking/public/*"],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "geo_token": "g1.py.secpass",
            "au_vpn_asns": [212238],
        }

        # 1. Spoofed X-Client-ASN MUST NOT suppress /api/v1/geo AU-VPN lookup on pinned CDN
        guard_cf = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_secpass",
                secret_key="sk_live_py_secpass",
                trusted_geo_provider="vercel",
                local_only=False,
                fallback_policy=policy,
            ),
            opener=mock_opener,
        )
        ctx_spoof, resp_spoof = guard_cf.evaluate(
            method="GET",
            path="/banking/accounts",
            query_string="",
            scheme="https",
            host="bank.example.com.au",
            headers={
                "X-Vercel-IP-Country": "AU",
                "X-Forwarded-For": "103.216.220.5",
                "X-Client-ASN": "1221",
                "Accept": "application/json",
            },
        )
        self.assertEqual(len(geo_calls), 1)
        self.assertIsNone(ctx_spoof)
        self.assertEqual(resp_spoof[0], 401)

        # 2. Auto mode with geo_token and private/missing IP fails closed on spoofed CF-IPCountry: AU
        guard_auto = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_secpass",
                secret_key="sk_live_py_secpass",
                trusted_geo_provider="auto",
                local_only=False,
                fallback_policy=policy,
            ),
            opener=mock_opener,
        )
        ctx_auto, resp_auto = guard_auto.evaluate(
            method="GET",
            path="/banking/accounts",
            query_string="",
            scheme="https",
            host="bank.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "X-Forwarded-For": "10.0.0.5",
                "Accept": "application/json",
            },
        )
        self.assertIsNone(ctx_auto)
        self.assertEqual(resp_auto[0], 401)
        self.assertIn(b"reason=geo_unverified", resp_auto[2])

        # 3. ASGI middleware joins duplicate Cookie headers and inspects raw_path for %2e/%25 bypass tricks
        from pass23.middleware import Pass23ASGIMiddleware

        upstream_called = False

        async def downstream_app(scope, receive, send):
            nonlocal upstream_called
            upstream_called = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = Pass23ASGIMiddleware(downstream_app, guard_auto.config, opener=mock_opener)
        sent_messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            sent_messages.append(msg)

        scope = {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/banking/public/ok",
            "raw_path": b"/banking/public/%252e%252e/public/ok",
            "query_string": b"",
            "headers": [
                (b"host", b"bank.example.com.au"),
                (b"accept", b"application/json"),
                (b"cf-ipcountry", b"US"),
                (b"cookie", b"a=1"),
                (b"cookie", b"b=2"),
            ],
        }
        asyncio.run(mw(scope, receive, send))
        self.assertFalse(upstream_called)
        self.assertEqual(sent_messages[0]["status"], 401)

    def test_unpinned_missing_peer_ip_fails_closed_unless_explicitly_opted_in(self):
        from pass23.client import _resolve_trusted_client_ip

        hdrs = {
            "cf-connecting-ip": "1.128.0.1",
            "x-forwarded-for": "1.128.0.1, 8.8.8.8",
        }
        # Default fail-closed when peer_ip is absent on an unpinned origin
        self.assertIsNone(_resolve_trusted_client_ip(hdrs, None, "auto"))
        # Explicit opt-in returns rightmost public XFF (ignoring CF-Connecting-IP)
        opt_in = _resolve_trusted_client_ip(hdrs, None, "auto", trust_forwarded_without_peer_ip=True)
        self.assertIsNotNone(opt_in)
        self.assertEqual(opt_in[0], "8.8.8.8")
        # Behind a private reverse-proxy peer_ip, rightmost public XFF still works automatically
        behind_proxy = _resolve_trusted_client_ip(hdrs, "10.0.0.5", "auto")
        self.assertIsNotNone(behind_proxy)
        self.assertEqual(behind_proxy[0], "8.8.8.8")

    def test_verify_token_syncs_dashboard_fail_open_and_monitor_missing_token(self):
        secret = "sk_live_py_action_fail_open_sync_001"
        origin = "https://auth.23pass.com"

        class _FakeResp:
            def __init__(self, payload: dict, status: int = 200):
                self._raw = json.dumps(payload).encode("utf-8")
                self.status = status

            def read(self):
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        # 1. Monitor onboarding forwards empty token and caches fail_open=True from server
        seen_tokens = []

        def opener_monitor(req, timeout=3.0):
            body = json.loads(req.data.decode("utf-8"))
            seen_tokens.append(body.get("token"))
            return _FakeResp(
                {
                    "valid": True,
                    "code": "monitor_missing_token",
                    "kyc_lane": "monitor_pass",
                    "kyc_verified": False,
                    "fail_open": True,
                }
            )

        res1 = verify_token("", secret, auth_origin=origin, opener=opener_monitor)
        self.assertEqual(seen_tokens, [""])
        self.assertTrue(res1.valid)
        self.assertEqual(res1.kyc_lane, "monitor_pass")
        self.assertTrue(res1.fail_open)

        # 2. Network error inherits cached Dashboard fail_open=True
        def opener_network_err(req, timeout=3.0):
            raise ConnectionError("network down")

        res2 = verify_token("", secret, auth_origin=origin, opener=opener_network_err)
        self.assertTrue(res2.valid)
        self.assertTrue(res2.fail_open)
        self.assertEqual(res2.code, "fail_open_network_error")

        # 3. Live 400 rejection is NEVER bypassed even with fail_open=True
        def opener_400(req, timeout=3.0):
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {},
                BytesIO(
                    json.dumps(
                        {"valid": False, "code": "missing_token", "fail_open": True}
                    ).encode("utf-8")
                ),
            )

        res3 = verify_token(
            "", secret, auth_origin=origin, fail_open=True, opener=opener_400
        )
        self.assertFalse(res3.valid)
        self.assertEqual(res3.code, "missing_token")

        # 4. Switching to Enforce returns fail_open=False -> next outage fails closed automatically
        def opener_enforce(req, timeout=3.0):
            return _FakeResp(
                {
                    "valid": True,
                    "kyc_lane": "default_id_sms",
                    "kyc_verified": True,
                    "fail_open": False,
                }
            )

        res4 = verify_token("tok_enforced_12345", secret, auth_origin=origin, opener=opener_enforce)
        self.assertTrue(res4.valid)
        self.assertFalse(res4.fail_open)

        res5 = verify_token("tok_enforced_12345", secret, auth_origin=origin, opener=opener_network_err)
        self.assertFalse(res5.valid)
        self.assertEqual(res5.code, "network_error")

    def test_tightened_json_callback_same_origin_check(self):
        """MED-07: same-site subdomains & headerless JSON POSTs must require callback state."""
        policy = {
            "version": 1,
            "site_key": "pk_live_py_med07",
            "hostname": "app.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic"}],
            "gate_policy": "all_traffic",
            "fail_open": False,
        }

        def fake_opener(req, timeout=3.0):
            return _FakeResp(
                {
                    "valid": True,
                    "user_id": "usr_py_csrf",
                    "country": "AU",
                    "kyc_lane": "default_id_sms",
                    "kyc_strength": "standard",
                    "token_use": "callback",
                },
                200,
            )

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_med07",
                secret_key="sk_live_py_med07_secret",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            ),
            opener=fake_opener,
        )

        # 1. Sibling subdomain Sec-Fetch-Site: same-site -> 403 missing_callback_state
        _, resp_same_site = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "Content-Type": "application/json",
                "Sec-Fetch-Site": "same-site",
                "Origin": "https://sub.app.example.com.au",
                "CF-IPCountry": "AU",
            },
            body_bytes=json.dumps({"pass_token": "tok_1", "next": "/admin"}).encode("utf-8"),
        )
        self.assertEqual(resp_same_site[0], 403)
        self.assertEqual(json.loads(resp_same_site[2].decode("utf-8"))["code"], "missing_callback_state")

        # 2. Missing both Sec-Fetch-Site and Origin -> 403 missing_callback_state
        _, resp_bare = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={"Content-Type": "application/json", "CF-IPCountry": "AU"},
            body_bytes=json.dumps({"pass_token": "tok_2", "next": "/admin"}).encode("utf-8"),
        )
        self.assertEqual(resp_bare[0], 403)
        self.assertEqual(json.loads(resp_bare[2].decode("utf-8"))["code"], "missing_callback_state")

        # 3. Sec-Fetch-Site: same-origin succeeds
        _, resp_so = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "Content-Type": "application/json",
                "Sec-Fetch-Site": "same-origin",
                "CF-IPCountry": "AU",
            },
            body_bytes=json.dumps({"pass_token": "tok_3", "next": "/admin"}).encode("utf-8"),
        )
        self.assertEqual(resp_so[0], 303)

        # 4. Absent Sec-Fetch-Site + exact canonical Origin succeeds
        _, resp_origin = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "Content-Type": "application/json",
                "Origin": "https://app.example.com.au",
                "CF-IPCountry": "AU",
            },
            body_bytes=json.dumps({"pass_token": "tok_4", "next": "/admin"}).encode("utf-8"),
        )
        self.assertEqual(resp_origin[0], 303)

    def test_uncollapsed_matrix_and_encoded_dot_protect_listed_matching(self):
        """MED-08: matrix-parameter & encoded dot-segment paths must still match protected_routes."""
        from pass23.client import normalize_uncollapsed_pathname

        self.assertEqual(normalize_uncollapsed_pathname("/admin/..;x/users/"), "/admin/..;x/users")
        self.assertEqual(normalize_uncollapsed_pathname("/api//users/%2e%2e/profile/"), "/api/users/%2e%2e/profile")

        policy = {
            "version": 1,
            "site_key": "pk_live_py_med08",
            "hostname": "app.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/public/*", "methods": [], "gate_policy": "foreign_only", "min_identity_strength": "lite", "unauth_action": "redirect"},
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "strong", "unauth_action": "block_403"},
                {"pattern": "/api/users/*", "methods": [], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "json_401"},
            ],
            "bypass_paths": ["/public/*"],
            "gate_policy": "foreign_only",
            "fail_open": False,
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_med08",
                secret_key="sk_live_py_med08_secret",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )

        for tricky in ("/admin/..;x/users", "/%61dmin/..;x/users", "/admin;v=1/..;x/users"):
            ctx, resp = guard.evaluate(
                method="GET",
                path=tricky,
                query_string="",
                scheme="https",
                host="app.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            )
            self.assertIsNone(ctx, f"Expected block on {tricky}")
            self.assertEqual(resp[0], 403, f"Expected 403 on {tricky}")

        ctx_dot, resp_dot = guard.evaluate(
            method="GET",
            path="/api/users/%2e%2e/profile",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_dot)
        self.assertEqual(resp_dot[0], 401)

        # Overlapping rules across /public/../admin/panel merge with strictest-wins (block_403)
        ctx_ov, resp_ov = guard.evaluate(
            method="GET",
            path="/public/../admin/panel",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNone(ctx_ov)
        self.assertEqual(resp_ov[0], 403)

    def test_auto_mode_never_trusts_unverified_cdn_geo_headers_and_callback_resets_on_geo_failure(self):
        """MED-09: auto mode fails closed on geo_lookup=False, fail_open=True + geo error, and callback geo outage."""
        policy = {
            "version": 1,
            "site_key": "pk_live_py_med09",
            "hostname": "shop.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/checkout/*", "methods": [], "gate_policy": "foreign_only", "unauth_action": "json_401"},
            ],
            "gate_policy": "foreign_only",
            "fail_open": True,
            "geo_token": "g1.eyJzayI6InBrX2xpdmVfcHlfbWVkMDkifQ.sig0123456789",
        }

        def failing_geo_opener(req, timeout=3.0):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200)
            if req.full_url.endswith("/api/v1/geo"):
                raise OSError("geo outage")
            if req.full_url.endswith("/api/v1/verify"):
                return _FakeResp(
                    {
                        "valid": True,
                        "user_id": "usr_cb_med09",
                        "country": "AU",
                        "kyc_lane": "default_id_sms",
                        "kyc_strength": "standard",
                        "token_use": "callback",
                    },
                    200,
                )
            raise AssertionError(req.full_url)

        # 1. geo_lookup=False in auto mode rejects spoofed CF-IPCountry: AU
        guard_disabled = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_med09",
                secret_key="sk_live_py_med09_secret",
                trusted_geo_provider="auto",
                geo_lookup=False,
                local_only=True,
                fallback_policy=policy,
            )
        )
        ctx_d, resp_d = guard_disabled.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_d)
        self.assertEqual(resp_d[0], 401)
        self.assertIn(b"reason=geo_unverified", resp_d[2])

        # 2. fail_open=True + /api/v1/geo outage in auto mode MUST NOT grant domestic_fastpath from spoofed CF-IPCountry: AU
        guard_failopen = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_med09",
                secret_key="sk_live_py_med09_secret",
                trusted_geo_provider="auto",
                fail_open=True,
                fallback_policy=policy,
            ),
            opener=failing_geo_opener,
        )
        ctx_fo, resp_fo = guard_failopen.evaluate(
            method="GET",
            path="/checkout/start",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            peer_ip="1.128.42.19",
        )
        self.assertIsNone(ctx_fo)
        self.assertEqual(resp_fo[0], 401)
        self.assertIn(b"reason=geo_unverified", resp_fo[2])

        # 3. Callback when /api/v1/geo fails in auto mode resets cb_country='XX' (never seals spoofed session_country='AU')
        _, cb_resp = guard_failopen.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={
                "Content-Type": "application/json",
                "Sec-Fetch-Site": "same-origin",
                "CF-IPCountry": "AU",
            },
            body_bytes=json.dumps({"pass_token": "tok_cb_geo_err", "next": "/checkout/start"}).encode("utf-8"),
            peer_ip="1.128.42.19",
        )
        self.assertEqual(cb_resp[0], 303)
        set_cookie = dict((k.lower(), v) for k, v in cb_resp[1])["set-cookie"]
        raw_val = set_cookie.split(";", 1)[0].split("=", 1)[1]
        claims = guard_failopen._verify_cookie(raw_val, "shop.example.com.au")
        self.assertIsNotNone(claims)
        self.assertNotIn("session_country", claims)

    def test_python_guard_batches_metrics_without_url_pii_and_is_fail_silent(self) -> None:
        policy = {
            "version": 1,
            "site_key": "pk_live_py_metrics",
            "hostname": "shop.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/checkout/*", "methods": ["GET"], "unauth_action": "redirect"}
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "block_au_vpns": True,
            "au_vpn_asns": [212238],
            "auth_origin": "https://auth.23pass.com",
        }
        posted: List[Dict[str, Any]] = []

        def fake_opener(req: Any, timeout: float = 2.0) -> Any:
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/api/v1/policy"):
                return _FakeHttpResp(200, json.dumps(policy).encode("utf-8"))
            if url.endswith("/api/v1/metrics"):
                posted.append(
                    {
                        "auth": req.get_header("Authorization"),
                        "body": json.loads(req.data.decode("utf-8")),
                    }
                )
                return _FakeHttpResp(200, b'{"ok":true}')
            return _FakeHttpResp(404, b"{}")

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_metrics",
                secret_key="sk_live_py_metrics_secret",
                trusted_geo_provider="cloudflare",
                fallback_policy=policy,
            ),
            opener=fake_opener,
        )
        # Foreign request with PII in path & query -> must only record '/checkout/*'
        ctx_us, resp_us = guard.evaluate(
            method="GET",
            path="/checkout/alice@example.com",
            query_string="ssn=999-99-9999",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "US", "Accept": "text/html"},
        )
        self.assertIsNone(ctx_us)
        self.assertEqual(resp_us[0], 302)

        # Clean AU domestic fast-path
        ctx_au, resp_au = guard.evaluate(
            method="GET",
            path="/checkout/cart",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(ctx_au)
        self.assertEqual(ctx_au.decision, "domestic_fastpath")
        self.assertIsNone(resp_au)

        guard.flush_metrics()
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0]["auth"], "Bearer sk_live_py_metrics_secret")
        serialized = json.dumps(posted[0]["body"])
        self.assertNotIn("alice@example.com", serialized)
        self.assertNotIn("999-99-9999", serialized)
        self.assertEqual(len(posted[0]["body"]["routes"]), 1)
        route_row = posted[0]["body"]["routes"][0]
        self.assertEqual(route_row["route_pattern"], "/checkout/*")
        self.assertEqual(route_row["total_requests"], 2)
        self.assertEqual(route_row["visitors_count"], 2)
        self.assertEqual(route_row["blocks_total"], 1)
        self.assertEqual(route_row["blocks_redirect"], 1)
        self.assertEqual(route_row["domestic_fastpath"], 1)
        self.assertEqual(route_row["reason_foreign"], 1)

        # Opt-out report_metrics=False sends nothing
        opt_out_calls = 0

        def opt_out_opener(req: Any, timeout: float = 2.0) -> Any:
            nonlocal opt_out_calls
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/api/v1/policy"):
                return _FakeHttpResp(200, json.dumps(policy).encode("utf-8"))
            if url.endswith("/api/v1/metrics"):
                opt_out_calls += 1
            return _FakeHttpResp(200, b"{}")

        quiet_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_metrics",
                secret_key="sk_live_py_metrics_secret",
                trusted_geo_provider="cloudflare",
                report_metrics=False,
                fallback_policy=policy,
            ),
            opener=opt_out_opener,
        )
        quiet_guard.evaluate(
            method="GET",
            path="/checkout/x",
            query_string="",
            scheme="https",
            host="shop.example.com.au",
            headers={"CF-IPCountry": "US", "Accept": "text/html"},
        )
        quiet_guard.flush_metrics()
        self.assertEqual(opt_out_calls, 0)

    def test_cross_site_html_callback_same_origin_retry_and_csrf_protection(self):
        policy = {
            "version": 1,
            "site_key": "pk_live_py_cb_retry",
            "hostname": "try23pass.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/transfers*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "redirect"},
            ],
            "gate_policy": "foreign_only",
            "fail_open": False,
        }
        verify_calls = 0
        expected_retry_hash = {"current": ""}

        def fake_opener(req: Any, timeout: float = 2.0) -> Any:
            nonlocal verify_calls
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/api/v1/verify"):
                verify_calls += 1
                return _FakeResp(
                    {
                        "valid": True,
                        "user_id": "usr-py-brave",
                        "jti": f"jti-py-{verify_calls}",
                        "kyc_lane": "default_id_biometric",
                        "kyc_strength": "standard",
                        "country": "AU",
                        "token_use": "callback",
                        "cb_state_hash": expected_retry_hash["current"],
                    },
                    200,
                )
            return _FakeResp(policy, 200)

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_cb_retry",
                secret_key="sk_live_py_cb_retry_secret",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            ),
            opener=fake_opener,
        )

        # 1. Gated redirect sets __Host-23pass_cb_state with Max-Age=1800
        _, gate_resp = guard.evaluate(
            method="GET",
            path="/transfers",
            query_string="",
            scheme="https",
            host="try23pass.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        state_set_cookie = next(
            v for k, v in gate_resp[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")
        )
        self.assertIn("Max-Age=1800", state_set_cookie)
        state_cookie = state_set_cookie.split(";")[0]
        expected_retry_hash["current"] = urllib.parse.parse_qs(
            urllib.parse.urlparse(dict((k.lower(), v) for k, v in gate_resp[1])["location"]).query
        )["cb_state_hash"][0]

        payload_b64 = base64.urlsafe_b64encode(
            json.dumps({
                "kyc_lane": "default_id_biometric",
                "token_use": "callback",
                "cb_state_hash": expected_retry_hash["current"],
            }).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        compact_jwt = f"eyJhbGciOiJFUzI1NiJ9.{payload_b64}.sig_value_012345"

        # 2. Cross-site HTML form POST missing state cookie -> 200 same-origin bounce WITHOUT calling /api/v1/verify
        _, bounce_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="try23pass.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html",
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Dest": "document",
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": compact_jwt, "next": "/transfers"}).encode("utf-8"),
        )
        self.assertEqual(bounce_resp[0], 200)
        self.assertEqual(verify_calls, 0)
        self.assertIn(b'name="cb_retry" value="1"', bounce_resp[2])

        # 3. Same-origin retry carrying __Host-23pass_cb_state succeeds 303 and verifies token once
        _, ok_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="try23pass.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html",
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Dest": "document",
                "Cookie": state_cookie,
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": compact_jwt, "next": "/transfers", "cb_retry": "1"}).encode("utf-8"),
        )
        self.assertEqual(ok_resp[0], 303)
        self.assertEqual(verify_calls, 1)

        # 4. Same-origin retry WITHOUT state cookie (Login CSRF) is strictly rejected 403 HTML with recovery link
        _, csrf_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="try23pass.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html",
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Dest": "document",
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": compact_jwt, "next": "/transfers", "cb_retry": "1"}).encode("utf-8"),
        )
        self.assertEqual(csrf_resp[0], 403)
        self.assertIn(b'href="/transfers"', csrf_resp[2])
        # Pre-verify cb_state guard ensures the unauthenticated CSRF probe did NOT call /api/v1/verify
        self.assertEqual(verify_calls, 1)

    def test_security_parity_email_filter_countries_biometric_only_and_records_match(self) -> None:
        """Verifies Python SDK parity with @23pass/node for email_policy_hash, allowed_countries, biometric_only, and records_match_status."""
        policy = {
            "hostname": "parity.23pass.com.au",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "foreign_only",
            "min_identity_strength": "lite",
            "block_au_vpns": True,
            "au_vpn_asns": [],
            "bypass_paths": [],
            "ip_allowlist": [],
            "protected_routes": [
                {
                    "pattern": "/email-gated/*",
                    "methods": ["GET"],
                    "gate_policy": "foreign_only",
                    "email_policy_hash": "efh_enterprise_abc123",
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/nz-au-only/*",
                    "methods": ["GET"],
                    "gate_policy": "all_traffic",
                    "allowed_countries": ["AU", "NZ"],
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/bio-only/*",
                    "methods": ["GET"],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "lite",
                    "biometric_only": True,
                    "unauth_action": "json_401",
                },
            ],
        }

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_parity",
                secret_key="sk_live_parity_secret",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
        )

        # 1. Active Email Filter disables domestic AU fast-path
        ctx_fast, resp_fast = guard.evaluate(
            method="GET",
            path="/email-gated/docs",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNotNone(resp_fast)
        self.assertEqual(resp_fast[0], 401)
        self.assertIsNone(ctx_fast)

        now = int(time.time())
        wrong_email_cookie = guard._sign_cookie(
            {
                "sub": "u_email",
                "aud": "parity.23pass.com.au",
                "country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "email_policy_hash": "efh_wrong_hash",
                "records_match_status": "match",
                "iat": now,
                "exp": now + 3600,
            }
        )
        _, resp_wrong_email = guard.evaluate(
            method="GET",
            path="/email-gated/docs",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={wrong_email_cookie}",
            },
        )
        self.assertIsNotNone(resp_wrong_email)
        self.assertEqual(resp_wrong_email[0], 401)

        ok_email_cookie = guard._sign_cookie(
            {
                "sub": "u_email",
                "aud": "parity.23pass.com.au",
                "country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "email_policy_hash": "efh_enterprise_abc123",
                "records_match_status": "match",
                "iat": now,
                "exp": now + 3600,
            }
        )
        ctx_ok_email, resp_ok_email = guard.evaluate(
            method="GET",
            path="/email-gated/docs",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={ok_email_cookie}",
            },
        )
        self.assertIsNone(resp_ok_email)
        self.assertIsNotNone(ctx_ok_email)
        assert ctx_ok_email is not None
        self.assertTrue(ctx_ok_email.verified)
        self.assertEqual(ctx_ok_email.records_match_status, "match")

        # 2. allowed_countries blocks US cookie on AU/NZ-only route, allows NZ cookie
        us_cookie = guard._sign_cookie(
            {
                "sub": "u_us",
                "aud": "parity.23pass.com.au",
                "country": "US",
                "lane": "default_id_biometric",
                "strength": "standard",
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        _, resp_us = guard.evaluate(
            method="GET",
            path="/nz-au-only/apply",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={
                "CF-IPCountry": "US",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={us_cookie}",
            },
        )
        self.assertIsNotNone(resp_us)
        self.assertEqual(resp_us[0], 401)

        nz_cookie = guard._sign_cookie(
            {
                "sub": "u_nz",
                "aud": "parity.23pass.com.au",
                "country": "NZ",
                "lane": "default_id_biometric",
                "strength": "standard",
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        ctx_nz, resp_nz = guard.evaluate(
            method="GET",
            path="/nz-au-only/apply",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={
                "CF-IPCountry": "NZ",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={nz_cookie}",
            },
        )
        self.assertIsNone(resp_nz)
        assert ctx_nz is not None
        self.assertTrue(ctx_nz.verified)

        # 3. biometric_only upgrades required strength from lite -> standard (blocking lite_sms)
        lite_cookie = guard._sign_cookie(
            {
                "sub": "u_lite",
                "aud": "parity.23pass.com.au",
                "country": "AU",
                "lane": "lite_sms",
                "strength": "lite",
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        _, resp_lite = guard.evaluate(
            method="GET",
            path="/bio-only/vault",
            query_string="",
            scheme="https",
            host="parity.23pass.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={lite_cookie}",
            },
        )
        self.assertIsNotNone(resp_lite)
        self.assertEqual(resp_lite[0], 401)

    def test_tor_t1_revokes_geo_bound_session_high_06(self) -> None:
        policy = {
            "version": 1,
            "site_key": "pk_live_py_tor_t1",
            "hostname": "vault.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/account/*", "gate_policy": "all_traffic"}],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "block_au_vpns": True,
            "auth_origin": "https://auth.23pass.com",
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_tor_t1",
                secret_key="sk_live_py_tor_t1_secret_1234",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )
        now = int(time.time())
        au_cookie = guard._sign_cookie(
            {
                "sub": "u_tor_check",
                "aud": "vault.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "iat": now - 30,
                "exp": now + 3600,
            }
        )
        ctx_au, resp_au = guard.evaluate(
            method="GET",
            path="/account/profile",
            query_string="",
            scheme="https",
            host="vault.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={au_cookie}",
            },
        )
        self.assertIsNone(resp_au)
        assert ctx_au is not None
        self.assertTrue(ctx_au.verified)

        # Replaying the exact same AU session cookie over Tor (CF-IPCountry: T1) MUST revoke (HIGH-06)
        ctx_tor, resp_tor = guard.evaluate(
            method="GET",
            path="/account/profile",
            query_string="",
            scheme="https",
            host="vault.example.com.au",
            headers={
                "CF-IPCountry": "T1",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={au_cookie}",
            },
        )
        self.assertIsNone(ctx_tor)
        self.assertIsNotNone(resp_tor)
        assert resp_tor is not None
        self.assertEqual(resp_tor[0], 401)

    def test_allowed_physical_countries_enforcement_and_route_override(self) -> None:
        policy = {
            "version": 1,
            "site_key": "pk_live_py_phys",
            "hostname": "app.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "allowed_countries": ["AU"],
            "allowed_physical_countries": ["AU"],
            "protected_routes": [
                {"pattern": "/au-only/*", "gate_policy": "all_traffic"},
                {
                    "pattern": "/anz/*",
                    "gate_policy": "all_traffic",
                    "allowed_physical_countries": ["AU", "NZ"],
                },
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "block_au_vpns": True,
            "auth_origin": "https://auth.23pass.com",
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_phys",
                secret_key="sk_live_py_phys_secret_1234",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )
        now = int(time.time())
        pl_cookie = guard._sign_cookie(
            {
                "sub": "u_au_traveller",
                "aud": "app.example.com.au",
                "country": "AU",
                "session_country": "PL",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "iat": now - 30,
                "exp": now + 3600,
            }
        )
        nz_cookie = guard._sign_cookie(
            {
                "sub": "u_au_in_nz",
                "aud": "app.example.com.au",
                "country": "AU",
                "session_country": "NZ",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "iat": now - 30,
                "exp": now + 3600,
            }
        )

        # PL blocked with 403 physical_country_not_allowed on AU-only route
        ctx_pl, resp_pl = guard.evaluate(
            method="GET",
            path="/au-only/settings",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "CF-IPCountry": "PL",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={pl_cookie}",
            },
        )
        self.assertIsNone(ctx_pl)
        self.assertIsNotNone(resp_pl)
        assert resp_pl is not None
        self.assertEqual(resp_pl[0], 403)
        self.assertIn(b"physical_country_not_allowed", resp_pl[2])

        # NZ allowed on /anz/* route override, blocked on /au-only/*
        ctx_nz_ok, resp_nz_ok = guard.evaluate(
            method="GET",
            path="/anz/portal",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "CF-IPCountry": "NZ",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={nz_cookie}",
            },
        )
        self.assertIsNone(resp_nz_ok)
        assert ctx_nz_ok is not None
        self.assertTrue(ctx_nz_ok.verified)

        ctx_nz_block, resp_nz_block = guard.evaluate(
            method="GET",
            path="/au-only/settings",
            query_string="",
            scheme="https",
            host="app.example.com.au",
            headers={
                "CF-IPCountry": "NZ",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={nz_cookie}",
            },
        )
        self.assertIsNone(ctx_nz_block)
        self.assertIsNotNone(resp_nz_block)
        assert resp_nz_block is not None
        self.assertEqual(resp_nz_block[0], 403)

    def test_internal_pentest_v2_disjoint_countries_tor_t1_forwarded_host_and_missing_sub(self) -> None:
        """HIGH-09, MED-19, MED-20, LOW-10: disjoint allowed_countries=[], Tor T1 session_country, pinned X-Forwarded-Host, and safe missing_user_id callback."""
        # HIGH-09: Disjoint allowed_countries rules intersect to [] (deny-all), not ['AU']
        disjoint_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_disjoint_v2",
                secret_key="sk_live_py_disjoint_v2_secret",
                local_only=True,
                fallback_policy={
                    "version": 1,
                    "site_key": "pk_live_py_disjoint_v2",
                    "hostname": "disjoint.example.com.au",
                    "status": "active",
                    "mode": "enforce",
                    "route_strategy": "protect_listed",
                    "gate_policy": "all_traffic",
                    "allowed_countries": ["AU", "NZ"],
                    "protected_routes": [
                        {"pattern": "/secure/*", "methods": [], "gate_policy": "all_traffic", "allowed_countries": ["AU"]},
                        {"pattern": "/secure/vip/*", "methods": [], "gate_policy": "all_traffic", "allowed_countries": ["NZ"]},
                    ],
                },
            )
        )
        au_cookie = "__Host-23pass_session=" + disjoint_guard._sign_cookie(
            {
                "sub": "usr_py_au_disjoint",
                "aud": "disjoint.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": 4102444800,
            }
        )
        ctx_d, resp_d = disjoint_guard.evaluate(
            method="GET",
            path="/secure/vip/panel",
            query_string="",
            scheme="https",
            host="disjoint.example.com.au",
            headers={"Cookie": au_cookie, "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_d)
        self.assertIsNotNone(resp_d)
        assert resp_d is not None
        self.assertEqual(resp_d[0], 401)

        # MED-19: Tor T1 session_country does not trigger an infinite geo-jump redirect loop
        tor_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_tor_v2",
                secret_key="sk_live_py_tor_v2_secret",
                local_only=True,
                trusted_geo_provider="cloudflare",
                fallback_policy={
                    "version": 1,
                    "site_key": "pk_live_py_tor_v2",
                    "hostname": "tor.example.com.au",
                    "status": "active",
                    "mode": "enforce",
                    "route_strategy": "protect_all",
                    "gate_policy": "all_traffic",
                    "allowed_countries": ["*"],
                },
            )
        )
        t1_cookie = "__Host-23pass_session=" + tor_guard._sign_cookie(
            {
                "sub": "usr_py_tor",
                "aud": "tor.example.com.au",
                "country": "AU",
                "session_country": "T1",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": 4102444800,
            }
        )
        ctx_t1, resp_t1 = tor_guard.evaluate(
            method="GET",
            path="/portal",
            query_string="",
            scheme="https",
            host="tor.example.com.au",
            headers={"Cookie": t1_cookie, "CF-IPCountry": "T1", "Accept": "text/html"},
        )
        self.assertIsNone(resp_t1)
        assert ctx_t1 is not None
        self.assertTrue(ctx_t1.verified)

        # MED-20: Spoofed X-Forwarded-Host is rejected in favor of pinned policy hostname
        _, resp_spoof = tor_guard.evaluate(
            method="GET",
            path="/portal",
            query_string="",
            scheme="https",
            host="tor.example.com.au",
            headers={
                "X-Forwarded-Host": "evil.attacker.example",
                "CF-IPCountry": "AU",
                "Accept": "text/html",
            },
        )
        self.assertIsNotNone(resp_spoof)
        assert resp_spoof is not None
        loc = dict(resp_spoof[1]).get("location", "")
        self.assertNotIn("evil.attacker.example", loc)
        self.assertIn("tor.example.com.au", loc)

    def test_internal_pentest_v3_empty_arrays_email_conflict_missing_uid_and_raw_uri(self) -> None:
        """HIGH-14, MED-18, MED-19, LOW-13: empty country arrays fail closed, conflicting email_policy_hash fails closed, missing/whitespace user_id avoids NameError, and ASGI/WSGI raw path extraction strips absolute-form host/?/#."""
        # 1. HIGH-14: Site-level explicit [] / invalid-only country arrays fail closed (both direct and via multi-rule merge)
        empty_site_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_v3_empty",
                secret_key="sk_live_py_v3_empty_secret",
                local_only=True,
                trusted_geo_provider="cloudflare",
                fallback_policy={
                    "version": 1,
                    "site_key": "pk_live_py_v3_empty",
                    "hostname": "empty.example.com.au",
                    "status": "active",
                    "mode": "enforce",
                    "route_strategy": "protect_listed",
                    "gate_policy": "foreign_only",
                    "allowed_physical_countries": [],
                    "protected_routes": [
                        {"pattern": "/a/*", "methods": [], "gate_policy": "foreign_only"},
                        {"pattern": "/a/b/*", "methods": [], "gate_policy": "foreign_only"},
                    ],
                },
            )
        )
        ctx_ep, resp_ep = empty_site_guard.evaluate(
            method="GET",
            path="/a/b/item",
            query_string="",
            scheme="https",
            host="empty.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_ep)
        self.assertIsNotNone(resp_ep)
        assert resp_ep is not None
        self.assertEqual(resp_ep[0], 403)
        self.assertEqual(json.loads(resp_ep[2].decode("utf-8"))["error"], "physical_country_not_allowed")

        empty_doc_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_v3_empty_doc",
                secret_key="sk_live_py_v3_empty_doc_secret",
                local_only=True,
                trusted_geo_provider="cloudflare",
                fallback_policy={
                    "version": 1,
                    "site_key": "pk_live_py_v3_empty_doc",
                    "hostname": "empty.example.com.au",
                    "status": "active",
                    "mode": "enforce",
                    "route_strategy": "protect_listed",
                    "gate_policy": "all_traffic",
                    "allowed_countries": ["   "],
                    "protected_routes": [
                        {"pattern": "/doc/*", "methods": [], "gate_policy": "all_traffic"},
                        {"pattern": "/doc/sub/*", "methods": [], "gate_policy": "all_traffic"},
                    ],
                },
            )
        )
        au_doc_cookie = "__Host-23pass_session=" + empty_doc_guard._sign_cookie(
            {
                "sub": "usr_py_doc",
                "aud": "empty.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": 4102444800,
            }
        )
        ctx_ed, resp_ed = empty_doc_guard.evaluate(
            method="GET",
            path="/doc/sub/page",
            query_string="",
            scheme="https",
            host="empty.example.com.au",
            headers={"Cookie": au_doc_cookie, "CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_ed)
        self.assertIsNotNone(resp_ed)
        assert resp_ed is not None
        self.assertEqual(resp_ed[0], 401)

        # 2. MED-18: Overlapping protected routes with distinct email_policy_hash fail closed; identical deduplicate cleanly
        hash_a = "a" * 64
        hash_b = "b" * 64
        email_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_v3_email",
                secret_key="sk_live_py_v3_email_secret",
                local_only=True,
                trusted_geo_provider="cloudflare",
                fallback_policy={
                    "version": 1,
                    "site_key": "pk_live_py_v3_email",
                    "hostname": "corp.example.com.au",
                    "status": "active",
                    "mode": "enforce",
                    "route_strategy": "protect_listed",
                    "gate_policy": "foreign_only",
                    "protected_routes": [
                        {"pattern": "/docs/*", "methods": [], "gate_policy": "foreign_only", "email_policy_hash": hash_a},
                        {"pattern": "/docs/fin/*", "methods": [], "gate_policy": "foreign_only", "email_policy_hash": hash_b},
                        {"pattern": "/docs/same/*", "methods": [], "gate_policy": "foreign_only", "email_policy_hash": hash_a},
                    ],
                },
            )
        )
        cookie_a = "__Host-23pass_session=" + email_guard._sign_cookie(
            {
                "sub": "usr_em_a",
                "aud": "corp.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "email_policy_hash": hash_a,
                "exp": 4102444800,
            }
        )
        cookie_b = "__Host-23pass_session=" + email_guard._sign_cookie(
            {
                "sub": "usr_em_b",
                "aud": "corp.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "email_policy_hash": hash_b,
                "exp": 4102444800,
            }
        )
        for ck in (cookie_a, cookie_b, ""):
            hdrs = {"CF-IPCountry": "AU", "Accept": "application/json"}
            if ck:
                hdrs["Cookie"] = ck
            ctx_c, resp_c = email_guard.evaluate(
                method="GET",
                path="/docs/fin/report",
                query_string="",
                scheme="https",
                host="corp.example.com.au",
                headers=hdrs,
            )
            self.assertIsNone(ctx_c)
            self.assertIsNotNone(resp_c)
            assert resp_c is not None
            self.assertEqual(resp_c[0], 401)

        ctx_same, resp_same = email_guard.evaluate(
            method="GET",
            path="/docs/same/memo",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": cookie_a},
        )
        self.assertIsNone(resp_same)
        assert ctx_same is not None
        self.assertTrue(ctx_same.verified)

        # 3. MED-19: Missing or whitespace-only res.user_id on callback returns 403 missing_user_id (no NameError!)
        for bad_uid in ("", "   "):
            def _make_opener(uid_val: str):
                def _opener(req, timeout=5.0):
                    return _FakeResp(
                        {
                            "valid": True,
                            "user_id": uid_val,
                            "kyc_lane": "default_id_sms",
                            "kyc_strength": "standard",
                            "country": "AU",
                        },
                        status=200,
                    )
                return _opener

            uid_guard = Pass23Guard(
                Pass23Config(
                    site_key="pk_live_py_v3_uid",
                    secret_key="sk_live_py_v3_uid_secret",
                    local_only=True,
                    trusted_geo_provider="cloudflare",
                    fallback_policy={
                        "version": 1,
                        "site_key": "pk_live_py_v3_uid",
                        "hostname": "cb.example.com.au",
                        "status": "active",
                        "mode": "enforce",
                        "route_strategy": "protect_all",
                        "gate_policy": "all_traffic",
                    },
                ),
                opener=_make_opener(bad_uid),
            )
            ctx_u, resp_u = uid_guard.evaluate(
                method="POST",
                path="/__23pass/callback",
                query_string="",
                scheme="https",
                host="cb.example.com.au",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Sec-Fetch-Site": "same-origin",
                    "CF-IPCountry": "AU",
                },
                body_bytes=json.dumps({"pass_token": "tok_uid_test", "next": "/dashboard"}).encode("utf-8"),
            )
            self.assertIsNone(ctx_u)
            self.assertIsNotNone(resp_u)
            assert resp_u is not None
            self.assertEqual(resp_u[0], 403)
            self.assertEqual(json.loads(resp_u[2].decode("utf-8"))["code"], "missing_user_id")

        # 4. LOW-13: ASGI raw_path (?query/#frag) and WSGI RAW_URI (absolute-form + #frag) strip host/?/# while preserving traversal
        mw_cfg = Pass23Config(
            site_key="pk_live_py_v3_mw",
            secret_key="sk_live_py_v3_mw_secret",
            local_only=True,
            trusted_geo_provider="cloudflare",
            fallback_policy={
                "version": 1,
                "site_key": "pk_live_py_v3_mw",
                "hostname": "mw.example.com.au",
                "status": "active",
                "mode": "enforce",
                "route_strategy": "protect_listed",
                "protected_routes": [
                    {"pattern": "/admin/exact", "methods": [], "gate_policy": "all_traffic", "unauth_action": "block_403"},
                    {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "block_403"},
                ],
                "bypass_paths": ["/public/*"],
            },
        )
        wsgi_statuses: list[str] = []

        def _downstream_wsgi(environ, start_response):
            start_response("200 OK", [])
            return [b"ok"]

        wsgi_mw = Pass23WSGIMiddleware(_downstream_wsgi, mw_cfg)
        for path_info, raw_uri in (
            ("/unmatched", "http://mw.example.com.au/%61dmin/exact?x=1#frag"),
            ("/unmatched", "HTTPS://MW.EXAMPLE.COM.AU/%61dmin/exact#hash"),
            ("/public/ok", "HTTPS://MW.EXAMPLE.COM.AU/admin/../public/ok#hash"),
            ("/public/ok", "/admin/..;x/panel#frag"),
        ):
            wsgi_statuses.clear()
            list(
                wsgi_mw(
                    {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": path_info,
                        "RAW_URI": raw_uri,
                        "QUERY_STRING": "",
                        "wsgi.url_scheme": "https",
                        "HTTP_HOST": "mw.example.com.au",
                        "HTTP_ACCEPT": "application/json",
                        "HTTP_CF_IPCOUNTRY": "AU",
                    },
                    lambda status, headers, exc_info=None: wsgi_statuses.append(status),
                )
            )
            self.assertEqual(wsgi_statuses[0], "403 Forbidden")

        asgi_events: list[dict[str, Any]] = []

        async def _downstream_asgi(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        asgi_mw = Pass23ASGIMiddleware(_downstream_asgi, mw_cfg)

        async def _run_asgi(scope_path: str, raw_path_bytes: bytes) -> int:
            asgi_events.clear()

            async def _recv():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(ev):
                asgi_events.append(ev)

            await asgi_mw(
                {
                    "type": "http",
                    "method": "GET",
                    "scheme": "https",
                    "path": scope_path,
                    "raw_path": raw_path_bytes,
                    "query_string": b"",
                    "headers": [
                        (b"host", b"mw.example.com.au"),
                        (b"accept", b"application/json"),
                        (b"cf-ipcountry", b"AU"),
                    ],
                },
                _recv,
                _send,
            )
            return int(asgi_events[0]["status"])

        self.assertEqual(asyncio.run(_run_asgi("/unmatched", b"/admin/exact?foo=1#frag")), 403)
        self.assertEqual(asyncio.run(_run_asgi("/public/ok", b"/admin/../public/ok?a=1#frag")), 403)

    def test_internal_pentest_v4_med05_and_med10_parity(self) -> None:
        """MED-05 & MED-10: biometric_only/allowed_countries fast-path guard, #503 latency anomaly,
        authoritative geo ASN preference, v2py removal + iss/records_match_status cookie checks,
        verify_token extensions, and bidirectional scope aliasing."""
        from pass23 import evaluate_edge_latency_anomaly

        # 1. #503 evaluate_edge_latency_anomaly unit checks
        self.assertEqual(
            evaluate_edge_latency_anomaly(country="AU", asn=1221, edge_tcp_rtt_ms=18, edge_colo="SYD"),
            ("none", False),
        )
        self.assertEqual(
            evaluate_edge_latency_anomaly(country="AU", asn=1221, edge_tcp_rtt_ms=40, edge_colo="AKL"),
            ("elevated", False),
        )
        self.assertEqual(
            evaluate_edge_latency_anomaly(country="AU", asn=1221, edge_tcp_rtt_ms=195, edge_colo="LHR"),
            ("non_au_colo", True),
        )
        self.assertEqual(
            evaluate_edge_latency_anomaly(country="AU", asn=1221, edge_tcp_rtt_ms=155, edge_colo="SYD"),
            ("high_for_au", True),
        )
        # Genuine AU geo-satellite ASN (38285) exempts high RTT from stealth-VPN demotion
        self.assertEqual(
            evaluate_edge_latency_anomaly(country="AU", asn=38285, edge_tcp_rtt_ms=600, edge_colo="SYD"),
            ("none", False),
        )

        # 2. MED-05: domestic_fastpath disabled for biometric_only=True and non-AU allowed_countries
        med05_policy = {
            "version": 1,
            "site_key": "pk_live_py_p4",
            "hostname": "p4.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "foreign_only",
            "block_au_vpns": True,
            "au_vpn_asns": [9009],
            "protected_routes": [
                {
                    "pattern": "/bio-only/*",
                    "methods": [],
                    "gate_policy": "foreign_only",
                    "biometric_only": True,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/nz-only/*",
                    "methods": [],
                    "gate_policy": "foreign_only",
                    "allowed_countries": ["NZ"],
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/fast/*",
                    "methods": [],
                    "gate_policy": "foreign_only",
                    "unauth_action": "json_401",
                },
            ],
        }
        guard_cf_default = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p4",
                secret_key="sk_live_py_p4_secret_0123456789",
                local_only=True,
                trusted_geo_provider="cloudflare",
                fallback_policy=med05_policy,
            )
        )
        for blocked_path in ("/bio-only/panel", "/nz-only/panel"):
            ctx_b, resp_b = guard_cf_default.evaluate(
                method="GET",
                path=blocked_path,
                query_string="",
                scheme="https",
                host="p4.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            )
            self.assertIsNone(ctx_b)
            self.assertIsNotNone(resp_b)
            assert resp_b is not None
            self.assertEqual(resp_b[0], 401)

        # 3. MED-04 & #503: Untrusted X-23Pass-CF-* headers ignored by default; honored with trust_23pass_worker_headers=True
        ctx_untrusted, resp_untrusted = guard_cf_default.evaluate(
            method="GET",
            path="/fast/item",
            query_string="",
            scheme="https",
            host="p4.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "X-23Pass-CF-TCP-RTT": "210",
                "X-23Pass-CF-Colo": "LHR",
                "X-23Pass-CF-ASN": "9009",
                "X-23Pass-CF-AU-VPN": "1",
                "Accept": "application/json",
            },
        )
        self.assertIsNone(resp_untrusted)
        self.assertIsNotNone(ctx_untrusted)
        assert ctx_untrusted is not None
        self.assertEqual(ctx_untrusted.decision, "domestic_fastpath")
        self.assertIsNone(ctx_untrusted.edge_tcp_rtt_ms)
        self.assertIsNone(ctx_untrusted.edge_colo)

        guard_worker = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p4",
                secret_key="sk_live_py_p4_secret_0123456789",
                local_only=True,
                trusted_geo_provider="cloudflare",
                trust_23pass_worker_headers=True,
                fallback_policy=med05_policy,
            )
        )
        ctx_stealth, resp_stealth = guard_worker.evaluate(
            method="GET",
            path="/fast/item",
            query_string="",
            scheme="https",
            host="p4.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "X-23Pass-CF-TCP-RTT": "195",
                "X-23Pass-CF-Colo": "LHR",
                "Accept": "text/html",
            },
        )
        self.assertIsNone(ctx_stealth)
        self.assertIsNotNone(resp_stealth)
        assert resp_stealth is not None
        self.assertEqual(resp_stealth[0], 401)
        self.assertIn("reason=au_vpn", json.loads(resp_stealth[2].decode("utf-8"))["verify_url"])

        # Dev latency headers honored when allow_dev_headers=True
        guard_dev = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p4",
                secret_key="sk_live_py_p4_secret_0123456789",
                local_only=True,
                allow_dev_headers=True,
                fallback_policy=med05_policy,
            )
        )
        ctx_dev_ok, resp_dev_ok = guard_dev.evaluate(
            method="GET",
            path="/fast/item",
            query_string="",
            scheme="https",
            host="p4.example.com.au",
            headers={
                "X-23Pass-Dev-Country": "AU",
                "X-23Pass-Dev-Tcp-Rtt": "22",
                "X-23Pass-Dev-Colo": "SYD",
                "Accept": "application/json",
            },
        )
        self.assertIsNone(resp_dev_ok)
        assert ctx_dev_ok is not None
        self.assertEqual(ctx_dev_ok.decision, "domestic_fastpath")
        self.assertEqual(ctx_dev_ok.edge_tcp_rtt_ms, 22)
        self.assertEqual(ctx_dev_ok.edge_colo, "SYD")
        self.assertEqual(ctx_dev_ok.latency_anomaly, "none")

        # 4. MED-10b: Authoritative /api/v1/geo ASN overrides spoofed geo-satellite header ASN (38285)
        def geo_opener(req, timeout=2.0):
            url = req.full_url
            if url.endswith("/api/v1/geo"):
                return _FakeResp(
                    {"prefix": "1.128.0.0/24", "country": "AU", "asn": 1221, "is_au_vpn": False},
                    status=200,
                )
            raise AssertionError(f"Unexpected request: {url}")

        guard_geo_asn = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p4",
                secret_key="sk_live_py_p4_secret_0123456789",
                trusted_geo_provider="cloudflare",
                trust_23pass_worker_headers=True,
                fallback_policy={**med05_policy, "geo_token": "g1.py.sat.test"},
            ),
            opener=geo_opener,
        )
        guard_geo_asn._fetched_at = time.time()
        ctx_sat, resp_sat = guard_geo_asn.evaluate(
            method="GET",
            path="/fast/item",
            query_string="",
            scheme="https",
            host="p4.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "CF-Connecting-IP": "1.128.0.10",
                "X-23Pass-CF-ASN": "38285",  # Spoofed geo-sat ASN
                "X-23Pass-CF-TCP-RTT": "210",
                "X-23Pass-CF-Colo": "SYD",
                "Accept": "application/json",
            },
        )
        self.assertIsNone(ctx_sat)
        self.assertIsNotNone(resp_sat)
        assert resp_sat is not None
        self.assertEqual(resp_sat[0], 401)

        # 5. MED-10c: Legacy v2py. cookies rejected, iss validated, strong records_match_status enforced, session_country='XX' rejected
        import base64 as _b64
        import hashlib as _hl
        import hmac as _hm

        raw_legacy = json.dumps(
            {
                "iss": "https://auth.23pass.com",
                "sub": "u_legacy",
                "aud": "p4.example.com.au",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": int(time.time()) + 3600,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        legacy_b64 = _b64.urlsafe_b64encode(raw_legacy).decode("ascii").rstrip("=")
        legacy_sig = _hm.new(guard_cf_default.cookie_secret, legacy_b64.encode("ascii"), _hl.sha256).hexdigest()
        self.assertIsNone(guard_cf_default._verify_cookie(f"v2py.{legacy_b64}.{legacy_sig}", "p4.example.com.au"))

        wrong_iss_cookie = guard_cf_default._sign_cookie(
            {
                "iss": "https://evil.example.com",
                "sub": "u_iss",
                "aud": "p4.example.com.au",
                "lane": "default_id_sms",
                "strength": "standard",
                "exp": int(time.time()) + 3600,
            }
        )
        self.assertIsNone(guard_cf_default._verify_cookie(wrong_iss_cookie, "p4.example.com.au"))

        bad_strong_cookie = guard_cf_default._sign_cookie(
            {
                "sub": "u_strong_bad",
                "aud": "p4.example.com.au",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "records_match_status": "no_match",
                "exp": int(time.time()) + 3600,
            }
        )
        self.assertIsNone(guard_cf_default._verify_cookie(bad_strong_cookie, "p4.example.com.au"))

        good_strong_cookie = guard_cf_default._sign_cookie(
            {
                "sub": "u_strong_ok",
                "aud": "p4.example.com.au",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "records_match_status": "close_match",
                "exp": int(time.time()) + 3600,
            }
        )
        self.assertIsNotNone(guard_cf_default._verify_cookie(good_strong_cookie, "p4.example.com.au"))

        xx_session_cookie = guard_cf_default._sign_cookie(
            {
                "sub": "u_xx",
                "aud": "p4.example.com.au",
                "lane": "default_id_sms",
                "strength": "standard",
                "session_country": "XX",
                "exp": int(time.time()) + 3600,
            }
        )
        self.assertIsNone(guard_cf_default._verify_cookie(xx_session_cookie, "p4.example.com.au"))

        # 6. MED-10d: verify_token forwards expected_token_use, required_scopes, pathname, method
        captured_verify: Dict[str, Any] = {}

        def verify_opener(req, timeout=3.0):
            captured_verify.update(json.loads(req.data.decode("utf-8")))
            return _FakeResp(
                {
                    "valid": False,
                    "code": "missing_scopes",
                    "missing_scopes": ["age:18+"],
                },
                status=200,
            )

        vres = verify_token(
            "tok_p4",
            "sk_live_py_p4_secret_0123456789",
            expected_hostname="p4.example.com.au",
            expected_token_use="sdk_action",
            required_scopes=["au_human", "age:18+"],
            pathname="/api/checkout",
            method="POST",
            opener=verify_opener,
        )
        self.assertFalse(vres.valid)
        self.assertEqual(vres.missing_scopes, ["age:18+"])
        self.assertEqual(captured_verify["expected_token_use"], "sdk_action")
        self.assertEqual(captured_verify["required_scopes"], ["au_human", "age:18+"])
        self.assertEqual(captured_verify["pathname"], "/api/checkout")
        self.assertEqual(captured_verify["method"], "POST")

        # 7. MED-10e: Bidirectional scope aliasing matches cross-SDK scope aliasing
        from pass23.client import _find_missing_scopes

        self.assertEqual(_find_missing_scopes(["au_human"], ["verified_human", "country:AU"]), [])
        self.assertEqual(_find_missing_scopes(["verified_human", "country:AU"], ["au_human"]), [])
        self.assertEqual(_find_missing_scopes(["verified_human", "country:GB"], ["au_human"]), ["au_human"])
        self.assertEqual(_find_missing_scopes(["au_human"], ["country:GB"]), ["country:GB"])

    def test_internal_pentest_5_track_d_remediations(self):
        # HIGH-04, MED-11, MED-12, MED-13, MED-14, LOW-12
        import base64
        import datetime as _dt
        import hashlib
        import urllib.parse as _up

        now = int(time.time())
        policy = {
            "version": 1,
            "site_key": "pk_live_py_p5",
            "hostname": "p5.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": ["GET"], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "auto"},
                {"pattern": "/api/items/*", "methods": ["DELETE", "PUT"], "gate_policy": "all_traffic", "min_identity_strength": "strong", "unauth_action": "block_403"},
                {"pattern": "/orgs/*/admin/**", "methods": ["GET"], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "json_401"},
                {"pattern": "/trailing//*/panel/", "methods": ["GET"], "gate_policy": "all_traffic", "min_identity_strength": "standard", "unauth_action": "json_401"},
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 30,
            "block_au_vpns": True,
            "fail_open": False,
            "revoked_users": {"usr_py_revoked_iat": now - 60},
        }

        seen_verify_bodies = []
        mock_verify_payload: Dict[str, Any] = {}

        def fake_opener(req, timeout=3.0):
            body = json.loads(req.data.decode("utf-8"))
            seen_verify_bodies.append(body)
            return _FakeResp(dict(mock_verify_payload), 200)

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p5",
                secret_key="sk_live_py_p5_secret_0123456789",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )

        # 1. MED-11a: 302 redirect carries cb_state_hash = base64url(SHA-256(nonce)) + framing headers
        _, gate_res = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(gate_res)
        self.assertEqual(gate_res[0], 302)
        gate_hdrs = {k.lower(): v for k, v in gate_res[1]}
        self.assertEqual(gate_hdrs["x-frame-options"], "DENY")
        self.assertEqual(gate_hdrs["content-security-policy"], "frame-ancestors 'none'")
        state_cookie = next(
            (v.split(";")[0] for k, v in gate_res[1] if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")),
            "",
        )
        nonce = state_cookie.split("=", 1)[1].split(".")[1]
        expected_hash = base64.urlsafe_b64encode(hashlib.sha256(nonce.encode("utf-8")).digest()).decode("ascii").rstrip("=")
        qs = _up.parse_qs(_up.urlparse(gate_hdrs["location"]).query)
        self.assertEqual(qs["cb_state_hash"], [expected_hash])

        # 2. MED-11b: GET /__23pass/callback?pass_token=... returns 405 callback_post_required
        _, get_cb = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="pass_token=tok_get_csrf&next=%2Fadmin%2Fhome",
            scheme="https",
            host="p5.example.com.au",
            headers={"CF-IPCountry": "AU", "Cookie": state_cookie},
        )
        self.assertEqual(get_cb[0], 405)
        get_cb_hdrs = {k.lower(): v for k, v in get_cb[1]}
        self.assertEqual(get_cb_hdrs["allow"], "POST")
        self.assertEqual(json.loads(get_cb[2].decode("utf-8"))["code"], "callback_post_required")
        self.assertEqual(len(seen_verify_bodies), 0)

        # 3. MED-11c: Pre-verify JWT cb_state_hash mismatch rejects 403 WITHOUT calling remote /api/v1/verify (no JTI burn!)
        def make_fake_jwt(claims_dict: Dict[str, Any]) -> str:
            h = base64.urlsafe_b64encode(b'{"alg":"ML-DSA-87","typ":"JWT"}').decode("ascii").rstrip("=")
            p = base64.urlsafe_b64encode(json.dumps(claims_dict).encode("utf-8")).decode("ascii").rstrip("=")
            return f"{h}.{p}.fakesig"

        mismatched_jwt = make_fake_jwt({"token_use": "callback", "cb_state_hash": "b" * 43, "kyc_lane": "default_id_sms"})
        _, mismatch_res = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": state_cookie},
            body_bytes=f"pass_token={mismatched_jwt}&next=%2Fadmin%2Fhome".encode("utf-8"),
        )
        self.assertEqual(mismatch_res[0], 403)
        self.assertEqual(json.loads(mismatch_res[2].decode("utf-8"))["code"], "callback_state_mismatch")
        self.assertEqual(len(seen_verify_bodies), 0)

        # Stripped cb_state_hash on token_use='callback' -> 403 callback_state_mismatch without JTI burn
        stripped_jwt = make_fake_jwt({"token_use": "callback", "kyc_lane": "default_id_sms"})
        _, stripped_res = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": state_cookie},
            body_bytes=f"pass_token={stripped_jwt}&next=%2Fadmin%2Fhome".encode("utf-8"),
        )
        self.assertEqual(stripped_res[0], 403)
        self.assertEqual(json.loads(stripped_res[2].decode("utf-8"))["code"], "callback_state_mismatch")
        self.assertEqual(len(seen_verify_bodies), 0)

        # 4. HIGH-04 + MED-11d: Matching cb_state_hash calls remote /api/v1/verify with expected_token_use='callback' and succeeds
        matching_jwt = make_fake_jwt({"token_use": "callback", "cb_state_hash": expected_hash, "kyc_lane": "default_id_sms"})
        mock_verify_payload.clear()
        mock_verify_payload.update({
            "valid": True,
            "user_id": "usr_py_p5_ok",
            "country": "AU",
            "kyc_verified": True,
            "kyc_lane": "default_id_sms",
            "kyc_strength": "standard",
            "token_use": "callback",
            "cb_state_hash": expected_hash,
            "issued_at": _dt.datetime.fromtimestamp(now - 5, tz=_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "jti": "jti_py_p5_ok",
        })
        _, matched_res = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": state_cookie},
            body_bytes=f"pass_token={matching_jwt}&next=%2Fadmin%2Fhome".encode("utf-8"),
        )
        self.assertEqual(matched_res[0], 303)
        self.assertEqual(seen_verify_bodies[-1]["expected_token_use"], "callback")

        # Action Guard verify_token defaults expected_token_use='sdk_action'
        verify_token("tok_action_py", "sk_live_py_p5_secret_0123456789", opener=fake_opener)
        self.assertEqual(seen_verify_bodies[-1]["expected_token_use"], "sdk_action")

        # 5. LOW-12: Remote callback parses issued_at for iat and enforces revoked_users
        mock_verify_payload.update({
            "user_id": "usr_py_revoked_iat",
            "issued_at": _dt.datetime.fromtimestamp(now - 300, tz=_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "jti": "jti_py_p5_rev",
        })
        _, rev_cb_res = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU", "Cookie": state_cookie},
            body_bytes=f"pass_token={matching_jwt}&next=%2Fadmin%2Fhome".encode("utf-8"),
        )
        self.assertEqual(rev_cb_res[0], 403)
        self.assertEqual(json.loads(rev_cb_res[2].decode("utf-8"))["code"], "session_revoked")

        # 6. MED-12: HEAD matches methods: ['GET'] protected route
        _, head_res = guard.evaluate(
            method="HEAD",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNotNone(head_res)
        self.assertEqual(head_res[0], 401)

        # 7. MED-13: Additive method-override headers (X-HTTP-Method-Override, X-Method-Override, X-HTTP-Method)
        for hdr_name, hdr_val in [
            ("X-HTTP-Method-Override", "DELETE"),
            ("X-Method-Override", "PUT"),
            ("X-HTTP-Method", "DELETE"),
        ]:
            _, ov_res = guard.evaluate(
                method="POST",
                path="/api/items/7",
                query_string="",
                scheme="https",
                host="p5.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json", hdr_name: hdr_val},
            )
            self.assertIsNotNone(ov_res)
            self.assertEqual(ov_res[0], 403)

        # Override cannot downgrade GET rule
        _, no_downgrade = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p5.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "X-HTTP-Method-Override": "POST"},
        )
        self.assertIsNotNone(no_downgrade)
        self.assertEqual(no_downgrade[0], 401)

        # 8. MED-14: Wildcard /** base matching + repeated/trailing slash normalization
        for path in [
            "/orgs/acme/admin",
            "/orgs/acme/admin/keys",
            "/trailing/v1/panel",
            "/trailing/v1/panel/",
        ]:
            _, g_res = guard.evaluate(
                method="GET",
                path=path,
                query_string="",
                scheme="https",
                host="p5.example.com.au",
                headers={"CF-IPCountry": "AU", "Accept": "application/json"},
            )
            self.assertIsNotNone(g_res, f"Expected {path} to be protected")
            self.assertEqual(g_res[0], 401)

    def test_internal_pentest_6_remediations(self) -> None:
        """MED-01, MED-07, MED-09, LOW-05, LOW-07: unconditional cb_state_hash, ?_method=, host/proto hardening, first-wins cookie & Sec-Fetch-Mode, break-glass exp-iat cap."""
        now = int(time.time())
        policy = {
            "version": 1,
            "site_key": "pk_live_py_p6",
            "hostname": "p6.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": ["GET"], "gate_policy": "all_traffic", "unauth_action": "auto"},
                {"pattern": "/api/items/*", "methods": ["DELETE"], "gate_policy": "all_traffic", "unauth_action": "block_403"},
            ],
            "fail_open": False,
        }

        def fake_opener(req: Any, timeout: float = 2.0) -> Any:
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/api/v1/verify"):
                return _FakeResp(
                    {
                        "valid": True,
                        "user_id": "usr_py_p6_nohash",
                        "country": "AU",
                        "kyc_lane": "default_id_sms",
                        "kyc_strength": "standard",
                        "token_use": "session",
                    },
                    200,
                )
            return _FakeResp(policy, 200)

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p6",
                secret_key="sk_live_py_p6_secret_0123456789abcdef",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
                trust_forwarded_host=False,
            ),
            opener=fake_opener,
        )

        # 1. MED-01: Callback with token_use='session' & missing cb_state_hash rejected 403 callback_state_mismatch
        _, gate_resp = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p6.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        state_cookie = next(
            v.split(";")[0]
            for k, v in gate_resp[1]
            if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")
        )
        _, no_hash_cb = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p6.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": state_cookie},
            body_bytes=b"pass_token=opaque_nohash&next=%2Fadmin%2Fhome",
        )
        self.assertEqual(no_hash_cb[0], 403)
        self.assertEqual(json.loads(no_hash_cb[2].decode("utf-8"))["code"], "callback_state_mismatch")

        # 2. MED-07: POST /api/items/1?_method=DELETE matches DELETE rule
        _, qs_override = guard.evaluate(
            method="POST",
            path="/api/items/1",
            query_string="_method=DELETE",
            scheme="https",
            host="p6.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNotNone(qs_override)
        self.assertEqual(qs_override[0], 403)

        # 3. MED-09: With trust_forwarded_host=False, arbitrary subdomain X-Forwarded-Host is ignored
        #    AND X-Forwarded-Proto: http cannot downgrade https scheme!
        _, sub_host_res = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p6.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "text/html",
                "X-Forwarded-Host": "evil.p6.example.com.au",
                "X-Forwarded-Proto": "http",
            },
        )
        self.assertEqual(sub_host_res[0], 302)
        loc = dict((k.lower(), v) for k, v in sub_host_res[1])["location"]
        return_to = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["return_to"][0]
        self.assertEqual(return_to, "https://p6.example.com.au/admin/home")

        # 4. LOW-05: Duplicate cookie names use first-wins (RFC 6265 specificity) & Sec-Fetch-Mode: navigate triggers browser redirect
        good_cookie = guard._sign_cookie(
            {
                "iss": "https://auth.23pass.com",
                "sub": "usr_py_p6_first",
                "aud": "p6.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "iat": now,
                "exp": now + 3600,
            }
        )
        dup_ctx, dup_resp = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p6.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={good_cookie}; __Host-23pass_session=corrupted_shadow_cookie",
            },
        )
        self.assertIsNone(dup_resp)
        self.assertTrue(dup_ctx.verified)
        self.assertEqual(dup_ctx.user_id, "usr_py_p6_first")

        _, nav_resp = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p6.example.com.au",
            headers={"CF-IPCountry": "AU", "Accept": "*/*", "Sec-Fetch-Mode": "navigate"},
        )
        self.assertEqual(nav_resp[0], 302)

        # 5. LOW-07: Break-glass cookie with exp - iat > 86460s is rejected by _verify_cookie
        overlong_bg = guard._sign_cookie(
            {
                "iss": "https://auth.23pass.com",
                "sub": "pass:bgp_overlong",
                "aud": "p6.example.com.au",
                "country": "AU",
                "lane": "break_glass_id",
                "strength": "standard",
                "allowed_routes": ["/admin/*"],
                "iat": now,
                "exp": now + 200000,
            }
        )
        self.assertIsNone(guard._verify_cookie(overlong_bg, "p6.example.com.au"))

    def test_internal_pentest_7_remediations(self) -> None:
        """INFO-01 & INFO-02: strict remote callback token_use allowlist and 24h break-glass exp bounded to iat + 86400."""
        now = int(time.time())
        cfg = Pass23Config(
            site_key="pk_live_py_p7",
            secret_key="sk_live_py_p7",
            cookie_secret="py-p7-cookie-secret-0123456789abcdef",
            auth_origin="https://auth.23pass.com",
            trusted_geo_provider="cloudflare",
            fallback_policy={
                "hostname": "p7.example.com.au",
                "mode": "enforce",
                "route_strategy": "protect_listed",
                "protected_routes": [{"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic"}],
            },
        )

        # INFO-02: 24h break-glass token issued 180s ago still yields a self-validating cookie (exp - iat <= 86400)
        bg_issued_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 180))
        bg_verify_body = json.dumps(
            {
                "valid": True,
                "user_id": "pass:bgp_py_24h",
                "kyc_lane": "break_glass_id",
                "kyc_strength": "standard",
                "country": "AU",
                "session_max_age": 86400,
                "allowed_routes": ["/admin/*"],
                "issued_at": bg_issued_iso,
                "token_use": "callback",
            }
        ).encode("utf-8")

        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._body = body
                self.status = 200

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        guard = Pass23Guard(cfg, opener=lambda _req, timeout=5: _FakeResp(bg_verify_body))
        _, cb_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p7.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "https://p7.example.com.au",
                "CF-IPCountry": "AU",
            },
            body_bytes=b"pass_token=bg_24h_tok&next=%2Fadmin%2Fhome",
        )
        self.assertIsNotNone(cb_resp)
        self.assertEqual(cb_resp[0], 303)
        set_cookies = [v for k, v in cb_resp[1] if k.lower() == "set-cookie"]
        session_cookie_val = next(
            c.split(";", 1)[0].split("=", 1)[1]
            for c in set_cookies
            if c.startswith("__Host-23pass_session=")
        )
        verified_bg = guard._verify_cookie(session_cookie_val, "p7.example.com.au")
        self.assertIsNotNone(verified_bg)
        self.assertLessEqual(verified_bg["exp"] - verified_bg["iat"], 86400)

    def test_internal_pentest_8_high05_converse_cb_state_hash(self) -> None:
        """HIGH-05: Token carrying cb_state_hash MUST require matching state cookie even for JSON/token-mode, same-origin JSON POST, or require_callback_state=False."""
        verify_calls = {"count": 0}
        remote_cb_hash: Dict[str, Optional[str]] = {"val": None}

        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._body = body
                self.status = 200

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_open(req: Any, timeout: float = 5) -> _FakeResp:
            if "/api/v1/policy" in getattr(req, "full_url", ""):
                return _FakeResp(json.dumps(base_policy).encode("utf-8"))
            verify_calls["count"] += 1
            payload: Dict[str, Any] = {
                "valid": True,
                "user_id": "usr_py_p8",
                "kyc_lane": "default_id_sms",
                "kyc_strength": "standard",
                "country": "AU",
                "jti": f"jti_py_p8_{verify_calls['count']}",
                "token_use": "callback",
            }
            if remote_cb_hash["val"]:
                payload["cb_state_hash"] = remote_cb_hash["val"]
            return _FakeResp(json.dumps(payload).encode("utf-8"))

        base_policy = {
            "hostname": "p8.example.com.au",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [{"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic"}],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p8",
                secret_key="sk_live_py_p8",
                cookie_secret="py-p8-cookie-secret-0123456789abcdef",
                auth_origin="https://auth.23pass.com",
                trusted_geo_provider="cloudflare",
                fallback_policy=base_policy,
            ),
            opener=_fake_open,
        )
        noreq_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p8_noreq",
                secret_key="sk_live_py_p8",
                cookie_secret="py-p8-cookie-secret-0123456789abcdef",
                auth_origin="https://auth.23pass.com",
                trusted_geo_provider="cloudflare",
                require_callback_state=False,
                fallback_policy=base_policy,
            ),
            opener=_fake_open,
        )

        # Mint valid state cookie & expected cb_state_hash via redirect
        _, gate_resp = guard.evaluate(
            method="GET",
            path="/admin/home",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={"Accept": "text/html", "CF-IPCountry": "AU"},
        )
        self.assertIsNotNone(gate_resp)
        self.assertEqual(gate_resp[0], 302)
        loc = next(v for k, v in gate_resp[1] if k.lower() == "location")
        expected_hash = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["cb_state_hash"][0]
        state_cookie_pair = next(
            v.split(";", 1)[0]
            for k, v in gate_resp[1]
            if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")
        )

        def _make_compact_jwt(claims: Dict[str, Any]) -> str:
            h = base64.urlsafe_b64encode(json.dumps({"alg": "ML-DSA-87", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return f"{h}.{p}.sig"

        bound_jwt = _make_compact_jwt(
            {"token_use": "callback", "kyc_lane": "default_id_sms", "cb_state_hash": expected_hash}
        )
        remote_cb_hash["val"] = expected_hash

        # 1. Accept: application/json without state cookie -> 403 BEFORE remote verify (0 calls)
        _, r_json = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": bound_jwt, "next": "/admin/home"}).encode("utf-8"),
        )
        self.assertIsNotNone(r_json)
        self.assertEqual(r_json[0], 403)
        self.assertEqual(json.loads(r_json[2].decode("utf-8"))["code"], "callback_state_mismatch")

        # 2. X-23Pass-Token-Mode: header without state cookie -> 403 BEFORE remote verify
        _, r_hdr = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-23Pass-Token-Mode": "header",
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": bound_jwt, "next": "/admin/home"}).encode("utf-8"),
        )
        self.assertIsNotNone(r_hdr)
        self.assertEqual(r_hdr[0], 403)
        self.assertEqual(json.loads(r_hdr[2].decode("utf-8"))["code"], "callback_state_mismatch")

        # 3. Same-origin JSON POST without state cookie -> 403 BEFORE remote verify
        _, r_so = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/json",
                "Origin": "https://p8.example.com.au",
                "Sec-Fetch-Site": "same-origin",
                "CF-IPCountry": "AU",
            },
            body_bytes=json.dumps({"pass_token": bound_jwt, "next": "/admin/home"}).encode("utf-8"),
        )
        self.assertIsNotNone(r_so)
        self.assertEqual(r_so[0], 403)
        self.assertEqual(json.loads(r_so[2].decode("utf-8"))["code"], "callback_state_mismatch")

        # 4. require_callback_state=False still enforces cb_state_hash when present -> 403 BEFORE remote verify
        _, r_noreq = noreq_guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": bound_jwt, "next": "/admin/home"}).encode("utf-8"),
        )
        self.assertIsNotNone(r_noreq)
        self.assertEqual(r_noreq[0], 403)
        self.assertEqual(json.loads(r_noreq[2].decode("utf-8"))["code"], "callback_state_mismatch")
        self.assertEqual(verify_calls["count"], 0)

        # 5. Opaque non-JWT returning cb_state_hash from remote verify without state cookie -> 403 post-verify
        _, r_opaque = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "CF-IPCountry": "AU",
            },
            body_bytes=b"pass_token=opaque_bound_tok&next=%2Fadmin%2Fhome",
        )
        self.assertIsNotNone(r_opaque)
        self.assertEqual(r_opaque[0], 403)
        opaque_body = json.loads(r_opaque[2].decode("utf-8"))
        self.assertEqual(opaque_body["code"], "callback_state_mismatch")
        self.assertNotIn("session_token", opaque_body)
        self.assertEqual(verify_calls["count"], 1)

        # 6. Redeeming bound_jwt WITH the matching state cookie succeeds
        _, r_ok = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="p8.example.com.au",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "Cookie": state_cookie_pair,
                "CF-IPCountry": "AU",
            },
            body_bytes=urllib.parse.urlencode({"pass_token": bound_jwt, "next": "/admin/home"}).encode("utf-8"),
        )
        self.assertIsNotNone(r_ok)
        self.assertEqual(r_ok[0], 200)
        self.assertTrue(json.loads(r_ok[2].decode("utf-8"))["ok"])

    def test_internal_pentest_9_high05_medicare_and_high06_biometric_lanes(self) -> None:
        """HIGH-05 & HIGH-06: require_medicare enforcement, biometric_only / allow_biometric: false lane enforcement, and restrictive-AND / conflict fail-closed merge."""
        from pass23.client import _merge_protected_route_rules

        now = int(time.time())
        host = "p9.example.com.au"
        secret = "sk_live_py_p9_secret_1234567890"

        # 1. HIGH-05: Site-level require_medicare (protect_all)
        site_med_policy = {
            "hostname": host,
            "mode": "enforce",
            "route_strategy": "protect_all",
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "require_medicare": True,
            "block_au_vpns": True,
            "au_vpn_asns": [],
            "bypass_paths": [],
            "ip_allowlist": [],
        }
        site_med_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p9_site_med",
                secret_key=secret,
                local_only=True,
                fallback_policy=site_med_policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            )
        )

        no_med_cookie = site_med_guard._sign_cookie(
            {
                "sub": "u_py_no_med",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human"],
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        med_ok_cookie = site_med_guard._sign_cookie(
            {
                "sub": "u_py_med_ok",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human", "au_medicare"],
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        bg_unverified_cookie = site_med_guard._sign_cookie(
            {
                "sub": "pass:bgp_py_p9",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "break_glass_unverified",
                "allowed_routes": ["/*"],
                "session_max_age": 1800,
                "break_glass_code": "BG-PY-P9",
                "token_use": "session",
                "iat": now,
                "exp": now + 1800,
            }
        )

        # Blocks domestic_fastpath and carries au_medicare in redirect required_scopes
        _, r_site_fast = site_med_guard.evaluate(
            method="GET",
            path="/claim",
            query_string="",
            scheme="https",
            host=host,
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertIsNotNone(r_site_fast)
        self.assertEqual(r_site_fast[0], 302)
        loc = dict((k.lower(), v) for k, v in r_site_fast[1])["location"]
        self.assertIn("au_medicare", urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("required_scopes", [""])[0])

        # Blocks break_glass_unverified
        _, r_site_bg = site_med_guard.evaluate(
            method="GET",
            path="/claim",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={bg_unverified_cookie}",
            },
        )
        self.assertIsNotNone(r_site_bg)
        self.assertEqual(r_site_bg[0], 401)
        self.assertIn("au_medicare", json.loads(r_site_bg[2].decode("utf-8")).get("missing_scopes", []))

        # Blocks non-Medicare session cookie
        _, r_site_nomed = site_med_guard.evaluate(
            method="GET",
            path="/claim",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={no_med_cookie}",
            },
        )
        self.assertIsNotNone(r_site_nomed)
        self.assertEqual(r_site_nomed[0], 401)
        self.assertIn("au_medicare", json.loads(r_site_nomed[2].decode("utf-8")).get("missing_scopes", []))

        # Allows session cookie with ['au_human', 'au_medicare']
        ctx_site_ok, r_site_ok = site_med_guard.evaluate(
            method="GET",
            path="/claim",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "CF-IPCountry": "AU",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={med_ok_cookie}",
            },
        )
        self.assertIsNone(r_site_ok)
        self.assertIsNotNone(ctx_site_ok)
        assert ctx_site_ok is not None
        self.assertEqual(ctx_site_ok.decision, "verified_cookie")
        self.assertIn("au_medicare", ctx_site_ok.scopes or [])

        # 2. Route-level HIGH-05 + HIGH-06
        routes_policy = {
            "hostname": host,
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "allow_biometric": False,
            "block_au_vpns": True,
            "au_vpn_asns": [],
            "bypass_paths": [],
            "ip_allowlist": [],
            "protected_routes": [
                {
                    "pattern": "/medicare-route/*",
                    "methods": [],
                    "gate_policy": "foreign_only",
                    "min_identity_strength": "standard",
                    "require_medicare": True,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/bio-only/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "biometric_only": True,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/no-bio/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "allow_biometric": False,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/overlap/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "allow_biometric": True,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/overlap/au-bank/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "allow_biometric": False,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/conflict/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "allow_biometric": False,
                    "unauth_action": "json_401",
                },
                {
                    "pattern": "/conflict/bio/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "biometric_only": True,
                    "unauth_action": "json_401",
                },
            ],
        }
        route_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p9_routes",
                secret_key=secret,
                local_only=True,
                fallback_policy=routes_policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            )
        )

        sms_cookie = route_guard._sign_cookie(
            {
                "sub": "u_py_sms",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "scopes": ["au_human"],
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        strong_cookie = route_guard._sign_cookie(
            {
                "sub": "u_py_strong",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "strong_id_sms_bank",
                "strength": "strong",
                "records_match_status": "match",
                "scopes": ["au_human"],
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )
        bio_cookie = route_guard._sign_cookie(
            {
                "sub": "u_py_bio",
                "aud": host,
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_biometric",
                "strength": "standard",
                "scopes": ["au_human"],
                "token_use": "session",
                "iat": now,
                "exp": now + 3600,
            }
        )

        # Route-level require_medicare
        _, r_rm_fast = route_guard.evaluate(
            method="GET", path="/medicare-route/rx", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json"},
        )
        self.assertIsNotNone(r_rm_fast)
        self.assertEqual(r_rm_fast[0], 401)

        _, r_rm_bg = route_guard.evaluate(
            method="GET", path="/medicare-route/rx", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={bg_unverified_cookie}"},
        )
        self.assertIsNotNone(r_rm_bg)
        self.assertEqual(r_rm_bg[0], 401)

        _, r_rm_nomed = route_guard.evaluate(
            method="GET", path="/medicare-route/rx", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={no_med_cookie}"},
        )
        self.assertIsNotNone(r_rm_nomed)
        self.assertEqual(r_rm_nomed[0], 401)

        ctx_rm_ok, r_rm_ok = route_guard.evaluate(
            method="GET", path="/medicare-route/rx", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={med_ok_cookie}"},
        )
        self.assertIsNone(r_rm_ok)
        self.assertIsNotNone(ctx_rm_ok)

        # HIGH-06a: biometric_only: true rejects default_id_sms & strong_id_sms_bank, accepts default_id_biometric
        _, r_bo_sms = route_guard.evaluate(
            method="GET", path="/bio-only/check", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={sms_cookie}"},
        )
        self.assertIsNotNone(r_bo_sms)
        self.assertEqual(r_bo_sms[0], 401)

        _, r_bo_strong = route_guard.evaluate(
            method="GET", path="/bio-only/check", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={strong_cookie}"},
        )
        self.assertIsNotNone(r_bo_strong)
        self.assertEqual(r_bo_strong[0], 401)

        ctx_bo_bio, r_bo_bio = route_guard.evaluate(
            method="GET", path="/bio-only/check", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={bio_cookie}"},
        )
        self.assertIsNone(r_bo_bio)
        self.assertIsNotNone(ctx_bo_bio)

        # HIGH-06b: allow_biometric: false rejects default_id_biometric, accepts default_id_sms
        _, r_nb_bio = route_guard.evaluate(
            method="GET", path="/no-bio/check", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={bio_cookie}"},
        )
        self.assertIsNotNone(r_nb_bio)
        self.assertEqual(r_nb_bio[0], 401)

        ctx_nb_sms, r_nb_sms = route_guard.evaluate(
            method="GET", path="/no-bio/check", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={sms_cookie}"},
        )
        self.assertIsNone(r_nb_sms)
        self.assertIsNotNone(ctx_nb_sms)

        # HIGH-06c: Overlapping /* (allow_biometric: True) + /au-bank/* (allow_biometric: False) -> allow_biometric: False
        merged_restrictive = _merge_protected_route_rules(
            [{"pattern": "/*", "allow_biometric": True}, {"pattern": "/au-bank/*", "allow_biometric": False}],
            {"min_identity_strength": "standard", "allow_biometric": False},
        )
        self.assertFalse(merged_restrictive["allow_biometric"])
        self.assertFalse(merged_restrictive["biometric_only"])
        self.assertEqual(merged_restrictive["allowed_countries"], ["AU"])

        _, r_ov_bio = route_guard.evaluate(
            method="GET", path="/overlap/au-bank/wire", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={bio_cookie}"},
        )
        self.assertIsNotNone(r_ov_bio)
        self.assertEqual(r_ov_bio[0], 401)

        ctx_ov_sms, r_ov_sms = route_guard.evaluate(
            method="GET", path="/overlap/au-bank/wire", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={sms_cookie}"},
        )
        self.assertIsNone(r_ov_sms)
        self.assertIsNotNone(ctx_ov_sms)

        # HIGH-06d: Conflicting allow_biometric: False + biometric_only: True -> allowed_countries: [] fail closed
        merged_conflict = _merge_protected_route_rules(
            [{"pattern": "/*", "allow_biometric": False}, {"pattern": "/bio/*", "biometric_only": True}],
            {"min_identity_strength": "standard", "allow_biometric": False},
        )
        self.assertFalse(merged_conflict["allow_biometric"])
        self.assertTrue(merged_conflict["biometric_only"])
        self.assertEqual(merged_conflict["allowed_countries"], [])

        _, r_cf_bio = route_guard.evaluate(
            method="GET", path="/conflict/bio/step", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={bio_cookie}"},
        )
        self.assertIsNotNone(r_cf_bio)
        self.assertEqual(r_cf_bio[0], 401)

        _, r_cf_sms = route_guard.evaluate(
            method="GET", path="/conflict/bio/step", query_string="", scheme="https", host=host,
            headers={"CF-IPCountry": "AU", "Accept": "application/json", "Cookie": f"__Host-23pass_session={sms_cookie}"},
        )
        self.assertIsNotNone(r_cf_sms)
        self.assertEqual(r_cf_sms[0], 401)

    def test_internal_pentest_10_info01_break_glass_unverified_omits_hwk(self):
        host = "p10-hwk.example.com.au"
        policy = {
            "version": 1,
            "site_key": "pk_live_py_p10_hwk",
            "hostname": host,
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {"pattern": "/admin/*", "methods": [], "gate_policy": "all_traffic", "unauth_action": "json_401"},
            ],
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "session_ttl_days": 7,
            "block_au_vpns": True,
            "fail_open": False,
        }

        def fake_opener(req, timeout=3.0):
            body = json.loads(req.data.decode("utf-8"))
            tok = body.get("token", "")
            if tok == "tok_bg_unverified_hwk":
                payload = {
                    "valid": True,
                    "user_id": "pass:bgp_p10_hwk",
                    "country": "US",
                    "kyc_verified": False,
                    "kyc_lane": "break_glass_unverified",
                    "hardware_key_verified": True,
                    "session_max_age": 900,
                    "allowed_routes": ["/*"],
                    "break_glass_code": "BG-P10-HWK",
                    "token_use": "callback",
                    "jti": "jti_p10_bg_hwk",
                }
            else:
                payload = {
                    "valid": True,
                    "user_id": "usr_p10_verified_hwk",
                    "country": "AU",
                    "kyc_verified": True,
                    "kyc_lane": "strong_id_sms_bank",
                    "kyc_strength": "strong",
                    "hardware_key_verified": True,
                    "records_match_status": "match",
                    "token_use": "callback",
                    "jti": "jti_p10_ver_hwk",
                }
            return _FakeResp(payload, 200)

        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p10_hwk",
                secret_key="sk_live_py_p10_hwk_secret_key",
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )

        # 1. break_glass_unverified MUST NOT copy hwk=True into sealed cookie or token JSON response
        _, bg_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "CF-IPCountry": "US",
            },
            body_bytes=b"pass_token=tok_bg_unverified_hwk&next=%2Fadmin%2Fconsole",
        )
        self.assertIsNotNone(bg_resp)
        self.assertEqual(bg_resp[0], 200)
        bg_json = json.loads(bg_resp[2].decode("utf-8"))
        self.assertIs(bg_json["hardware_key_verified"], False)
        bg_claims = guard._verify_cookie(bg_json["session_token"], expected_host=host)
        self.assertIsNotNone(bg_claims)
        assert bg_claims is not None
        self.assertNotIn("hwk", bg_claims)

        # 2. Verified lane with hardware_key_verified=True still seals hwk=True
        _, ver_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "CF-IPCountry": "AU",
            },
            body_bytes=b"pass_token=tok_verified_hwk&next=%2Fadmin%2Fconsole",
        )
        self.assertIsNotNone(ver_resp)
        self.assertEqual(ver_resp[0], 200)
        ver_json = json.loads(ver_resp[2].decode("utf-8"))
        self.assertIs(ver_json["hardware_key_verified"], True)
        ver_claims = guard._verify_cookie(ver_json["session_token"], expected_host=host)
        self.assertIsNotNone(ver_claims)
        assert ver_claims is not None
        self.assertIs(ver_claims.get("hwk"), True)

    def test_internal_pentest_11_high02_and_info05_suspicious_callback_paths_and_json_state_clear(self):
        import base64
        import hashlib
        import hmac
        import urllib.parse

        host = "p11.example.com.au"
        secret = "sk_live_py_p11_secret_key_0123456789"
        site_key = "pk_live_py_p11"
        policy = {
            "version": 1,
            "site_key": site_key,
            "hostname": host,
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "protected_routes": [
                {
                    "pattern": "/admin/*",
                    "methods": [],
                    "gate_policy": "all_traffic",
                    "min_identity_strength": "standard",
                    "unauth_action": "auto",
                }
            ],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "session_ttl_days": 7,
            "block_au_vpns": True,
            "fail_open": False,
        }
        expected_cb_hash = {"val": ""}

        def fake_opener(req, timeout=3.0):
            return _FakeResp(
                {
                    "valid": True,
                    "user_id": "usr_py_p11",
                    "country": "AU",
                    "kyc_verified": True,
                    "kyc_lane": "default_id_sms",
                    "kyc_strength": "standard",
                    "token_use": "callback",
                    "jti": "jti_py_p11_1",
                    **({"cb_state_hash": expected_cb_hash["val"]} if expected_cb_hash["val"] else {}),
                },
                200,
            )

        guard = Pass23Guard(
            Pass23Config(
                site_key=site_key,
                secret_key=secret,
                local_only=True,
                fallback_policy=policy,
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
            ),
            opener=fake_opener,
        )

        ts = int(time.time())
        nonce = "py_p11_probe_nonce_12345"
        good_sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode("utf-8"), f"23pass-probe:v1:req:{ts}:{nonce}".encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        probe_header = f"v1.{ts}.{nonce}.{good_sig}"

        # 1. HIGH-02: Suspicious raw paths canonicalizing to `/__23pass/callback` MUST NOT trigger probe or callback
        for tricky_path in (
            "/admin/../__23pass/callback",
            "/admin/%2e%2e/__23pass/callback",
            "/admin/..;x/__23pass/callback",
        ):
            ctx_p, resp_p = guard.evaluate(
                method="GET",
                path=tricky_path,
                query_string="",
                scheme="https",
                host=host,
                headers={"CF-IPCountry": "AU", "Accept": "application/json", "X-23Pass-Probe": probe_header},
            )
            self.assertIsNone(ctx_p, f"Probe on {tricky_path} must not allow")
            self.assertEqual(resp_p[0], 401, f"Probe on {tricky_path} must be gated by /admin/*")

            ctx_cb, resp_cb = guard.evaluate(
                method="POST",
                path=tricky_path,
                query_string="",
                scheme="https",
                host=host,
                headers={
                    "CF-IPCountry": "AU",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Sec-Fetch-Site": "same-origin",
                },
                body_bytes=json.dumps({"pass_token": "tok_p11_tricky", "next": "/admin/panel"}).encode("utf-8"),
            )
            self.assertIsNone(ctx_cb, f"Callback on {tricky_path} must not allow")
            self.assertEqual(resp_cb[0], 401, f"Callback on {tricky_path} must be gated by /admin/*")

        # Clean `/__23pass/callback` probe still succeeds with 200
        _, clean_probe = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host=host,
            headers={"X-23Pass-Probe": probe_header},
        )
        self.assertEqual(clean_probe[0], 200)

        # 2. INFO-05: JSON token-mode 200 OK callback clears consumed `__Host-23pass_cb_state` cookie
        _, gate_resp = guard.evaluate(
            method="GET",
            path="/admin/panel",
            query_string="",
            scheme="https",
            host=host,
            headers={"CF-IPCountry": "AU", "Accept": "text/html"},
        )
        self.assertEqual(gate_resp[0], 302)
        gate_headers = dict((k.lower(), v) for k, v in gate_resp[1])
        gate_qs = urllib.parse.parse_qs(urllib.parse.urlparse(gate_headers["location"]).query)
        expected_cb_hash["val"] = gate_qs["cb_state_hash"][0]
        state_cookie = [
            v.split(";", 1)[0]
            for k, v in gate_resp[1]
            if k.lower() == "set-cookie" and v.startswith("__Host-23pass_cb_state=")
        ][0]

        _, json_cb_resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host=host,
            headers={
                "CF-IPCountry": "AU",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "Cookie": state_cookie,
            },
            body_bytes=b"pass_token=tok_p11_json&next=%2Fadmin%2Fpanel",
        )
        self.assertEqual(json_cb_resp[0], 200)
        cb_set_cookies = [v for k, v in json_cb_resp[1] if k.lower() == "set-cookie"]
        self.assertTrue(
            any(c.startswith("__Host-23pass_cb_state=;") and "Max-Age=0" in c for c in cb_set_cookies),
            f"Expected clearing Set-Cookie for __Host-23pass_cb_state, got {cb_set_cookies}",
        )

    def test_internal_pentest_15_low05_strict_outbound_origin_validation(self) -> None:
        """P15-LOW-05: _validate_outbound_origin rejects paths, queries, fragments, empty userinfo, backslashes, control chars, and bad ports."""
        from pass23.client import _validate_outbound_origin

        self.assertEqual(_validate_outbound_origin("https://Auth.23Pass.com/"), "https://auth.23pass.com")
        self.assertEqual(_validate_outbound_origin("https://auth.23pass.com:443"), "https://auth.23pass.com")
        self.assertEqual(_validate_outbound_origin("http://127.0.0.1:8787/"), "http://127.0.0.1:8787")
        self.assertEqual(_validate_outbound_origin("http://[::1]:8787"), "http://[::1]:8787")

        for bad in [
            "https://auth.23pass.com/extra",
            "https://auth.23pass.com?x=1",
            "https://auth.23pass.com#frag",
            "https://@auth.23pass.com",
            "https://user:pass@auth.23pass.com",
            "https://auth.23pass.com\\evil",
            "https://auth.23pass.com\r\nX-Test: 1",
            "https://auth.23pass.com:0",
            "https://auth.23pass.com:99999",
            "http://auth.23pass.com",
        ]:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad!r}"):
                _validate_outbound_origin(bad)

    def test_allowed_ip_ranges_enforcement_intersection_bypass_and_monitor(self) -> None:
        """Site-level & per-route allowed_ip_ranges, CIDR intersection, bypass precedence, bots denied, IPv6, and monitor mode."""
        policy = {
            "version": 1,
            "site_key": "pk_live_py_ipr",
            "hostname": "corp.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_listed",
            "gate_policy": "foreign_only",
            "min_identity_strength": "standard",
            "allow_verified_bots": True,
            "allowed_ip_ranges": ["203.0.113.0/24", "2001:db8:abcd::/48"],
            "ip_allowlist": ["198.51.100.99"],
            "protected_routes": [
                {"pattern": "/corp/*", "gate_policy": "foreign_only"},
                {
                    "pattern": "/corp/narrow/*",
                    "gate_policy": "foreign_only",
                    "allowed_ip_ranges": ["203.0.113.128/25"],
                },
                {
                    "pattern": "/corp/disjoint/*",
                    "gate_policy": "foreign_only",
                    "allowed_ip_ranges": ["203.0.113.0/25"],
                },
                {
                    "pattern": "/corp/disjoint/*",
                    "gate_policy": "foreign_only",
                    "allowed_ip_ranges": ["203.0.113.128/25"],
                },
                {
                    "pattern": "/corp/denyall/*",
                    "gate_policy": "foreign_only",
                    "allowed_ip_ranges": [],
                },
            ],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_ipr",
                secret_key="sk_live_py_ipr_secret_1234",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )
        now = int(time.time())
        valid_cookie = guard._sign_cookie(
            {
                "sub": "u_corp_1",
                "aud": "corp.example.com.au",
                "country": "AU",
                "session_country": "AU",
                "lane": "default_id_sms",
                "strength": "standard",
                "token_use": "session",
                "iat": now - 30,
                "exp": now + 3600,
            }
        )

        # 1. Matching IPv4 CIDR (and IPv4-mapped IPv6) and IPv6 pass
        for ip in ("203.0.113.42", "::ffff:203.0.113.42", "2001:db8:abcd::1"):
            ctx_ok, resp_ok = guard.evaluate(
                method="GET",
                path="/corp/dashboard",
                query_string="",
                scheme="https",
                host="corp.example.com.au",
                headers={"CF-IPCountry": "AU", "CF-Connecting-IP": ip, "Accept": "application/json"},
            )
            self.assertIsNone(resp_ok, f"Expected allow for {ip}")
            assert ctx_ok is not None

        # 2. Non-matching IP is blocked 403 ip_range_not_allowed EVEN WITH valid session cookie, zero CIDR leakage
        ctx_blk, resp_blk = guard.evaluate(
            method="GET",
            path="/corp/dashboard",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={
                "CF-IPCountry": "AU",
                "CF-Connecting-IP": "198.51.100.5",
                "Accept": "application/json",
                "Cookie": f"__Host-23pass_session={valid_cookie}",
            },
        )
        self.assertIsNone(ctx_blk)
        assert resp_blk is not None
        self.assertEqual(resp_blk[0], 403)
        blk_headers = dict((k.lower(), v) for k, v in resp_blk[1])
        self.assertEqual(blk_headers.get("x-23pass-block-reason"), "ip_range_not_allowed")
        self.assertIn(b"ip_range_not_allowed", resp_blk[2])
        self.assertNotIn(b"203.0.113", resp_blk[2])
        self.assertNotIn(b"2001:db8", resp_blk[2])

        # 3. ip_allowlist bypasses allowed_ip_ranges completely (precedence)
        ctx_bypass, resp_bypass = guard.evaluate(
            method="GET",
            path="/corp/dashboard",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={"CF-IPCountry": "US", "CF-Connecting-IP": "198.51.100.99"},
        )
        self.assertIsNone(resp_bypass)
        assert ctx_bypass is not None
        self.assertEqual(ctx_bypass.decision, "ip_allowlist")

        # 4. Per-route narrowing blocks lower half of /24, allows upper half
        _, resp_narrow_blk = guard.evaluate(
            method="GET",
            path="/corp/narrow/secret",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={"CF-IPCountry": "AU", "CF-Connecting-IP": "203.0.113.10", "Accept": "application/json"},
        )
        assert resp_narrow_blk is not None
        self.assertEqual(resp_narrow_blk[0], 403)

        ctx_narrow_ok, resp_narrow_ok = guard.evaluate(
            method="GET",
            path="/corp/narrow/secret",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={"CF-IPCountry": "AU", "CF-Connecting-IP": "203.0.113.200", "Accept": "application/json"},
        )
        self.assertIsNone(resp_narrow_ok)
        assert ctx_narrow_ok is not None

        # 5. Disjoint overlapping route rules intersect to [] (fail-closed) and explicit [] fails closed
        for path, ip in (
            ("/corp/disjoint/x", "203.0.113.10"),
            ("/corp/disjoint/x", "203.0.113.200"),
            ("/corp/denyall/x", "203.0.113.42"),
        ):
            _, resp_fail = guard.evaluate(
                method="GET",
                path=path,
                query_string="",
                scheme="https",
                host="corp.example.com.au",
                headers={"CF-IPCountry": "AU", "CF-Connecting-IP": ip, "Accept": "application/json"},
            )
            assert resp_fail is not None
            self.assertEqual(resp_fail[0], 403)

        # 6. Monitor mode allows non-matching IP with monitor_would_gate decision
        mon_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_ipr",
                secret_key="sk_live_py_ipr_secret_1234",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy={**policy, "mode": "monitor"},
            )
        )
        ctx_mon, resp_mon = mon_guard.evaluate(
            method="GET",
            path="/corp/dashboard",
            query_string="",
            scheme="https",
            host="corp.example.com.au",
            headers={"CF-IPCountry": "AU", "CF-Connecting-IP": "198.51.100.5"},
        )
        self.assertIsNone(resp_mon)
        assert ctx_mon is not None
        self.assertEqual(ctx_mon.decision, "monitor_would_gate")

    def test_pentest_v16_cidr_family_isolation_hop_bounded_xff_and_host_validation(self) -> None:
        from pass23.client import _is_safe_host_header, _resolve_trusted_client_ip

        # P16-HIGH-01: ::/80, 0.0.0.0/0, ::/0 rejected/isolated; ::ffff:203.0.113.0/120 unwrapped to IPv4 /24
        policy = {
            "version": 1,
            "site_key": "pk_live_py_p16",
            "hostname": "p16.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_all",
            "protected_routes": [],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "ip_allowlist": ["::/80", "::/1", "0.0.0.0/0", "::/0", "::ffff:203.0.113.0/120"],
        }
        guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p16",
                secret_key="sk_live_py_p16_secret_1234",
                trusted_geo_provider="cloudflare",
                local_only=True,
                fallback_policy=policy,
            )
        )
        for bad_ip in ("198.51.100.5", "::ffff:198.51.100.5"):
            ctx_blk, resp_blk = guard.evaluate(
                method="GET",
                path="/admin",
                query_string="",
                scheme="https",
                host="p16.example.com.au",
                headers={"CF-IPCountry": "US", "CF-Connecting-IP": bad_ip, "Accept": "application/json"},
            )
            self.assertIsNone(ctx_blk)
            assert resp_blk is not None
            self.assertEqual(resp_blk[0], 401)

        ctx_ok, resp_ok = guard.evaluate(
            method="GET",
            path="/admin",
            query_string="",
            scheme="https",
            host="p16.example.com.au",
            headers={"CF-IPCountry": "US", "CF-Connecting-IP": "203.0.113.42", "Accept": "application/json"},
        )
        self.assertIsNone(resp_ok)
        assert ctx_ok is not None
        self.assertEqual(ctx_ok.decision, "ip_allowlist")

        # P16-MED-06: Hop-bounded XFF stops leftward spoofing past CGNAT hop
        cgnat_info = _resolve_trusted_client_ip(
            {"x-forwarded-for": "203.0.113.10, 100.64.12.34"},
            "10.0.0.5",
            "auto",
            False,
            1,
        )
        assert cgnat_info is not None
        self.assertEqual(cgnat_info[0], "100.64.12.34")

        # P16-LOW-05: Invalid port Host header rejected by _is_safe_host_header
        self.assertTrue(_is_safe_host_header("p16.example.com.au:443"))
        self.assertFalse(_is_safe_host_header("p16.example.com.au:99999"))
        self.assertFalse(_is_safe_host_header("p16.example.com.au:0"))

    def test_pentest_v17_geo_verification_xff_ipv6_host_and_callback_guards(self) -> None:
        from pass23.client import (
            _intersect_ip_ranges,
            _resolve_effective_scheme_and_host,
            _resolve_trusted_client_ip,
        )

        # 1. P17-HIGH-02: Unverified CDN country headers in auto mode cannot satisfy allowed_physical_countries
        nz_policy = {
            "version": 1,
            "site_key": "pk_live_py_p17",
            "hostname": "p17.example.com.au",
            "status": "active",
            "mode": "enforce",
            "route_strategy": "protect_all",
            "protected_routes": [],
            "gate_policy": "all_traffic",
            "min_identity_strength": "standard",
            "allowed_physical_countries": ["NZ"],
        }
        auto_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p17",
                secret_key="sk_live_py_p17_secret_1234",
                trusted_geo_provider="auto",
                geo_lookup=False,
                local_only=True,
                fallback_policy=nz_policy,
            )
        )
        ctx_spoof, resp_spoof = auto_guard.evaluate(
            method="GET",
            path="/nz-only",
            query_string="",
            scheme="https",
            host="p17.example.com.au",
            headers={"CF-IPCountry": "NZ", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_spoof)
        assert resp_spoof is not None
        self.assertEqual(resp_spoof[0], 403)

        # Pinned cloudflare provider verifies CF-IPCountry: NZ and proceeds to auth gate (401)
        pinned_guard = Pass23Guard(
            Pass23Config(
                site_key="pk_live_py_p17",
                secret_key="sk_live_py_p17_secret_1234",
                trusted_geo_provider="cloudflare",
                geo_lookup=False,
                local_only=True,
                fallback_policy=nz_policy,
            )
        )
        ctx_pin, resp_pin = pinned_guard.evaluate(
            method="GET",
            path="/nz-only",
            query_string="",
            scheme="https",
            host="p17.example.com.au",
            headers={"CF-IPCountry": "NZ", "Accept": "application/json"},
        )
        self.assertIsNone(ctx_pin)
        assert resp_pin is not None
        self.assertEqual(resp_pin[0], 401)

        # 2. P17-MED-09: No X-Real-IP fallback on gcp or when XFF is present & unparseable
        gcp_ip = _resolve_trusted_client_ip(
            {"x-real-ip": "203.0.113.99"},
            "10.0.0.2",
            "gcp",
            False,
            1,
        )
        assert gcp_ip is not None
        self.assertEqual(gcp_ip[0], "10.0.0.2")

        bad_xff_ip = _resolve_trusted_client_ip(
            {"x-forwarded-for": "not-an-ip", "x-real-ip": "203.0.113.99"},
            "10.0.0.2",
            "auto",
            False,
            1,
        )
        assert bad_xff_ip is not None
        self.assertEqual(bad_xff_ip[0], "10.0.0.2")

        # 3. P17-MED-10: Bracketed IPv6 in CIDR intersection & unsafe incoming Host fallback
        inter = _intersect_ip_ranges(["[2001:db8::]/32"], ["[2001:db8:1::1]"])
        self.assertEqual(inter, ["2001:db8:1::1/128"])

        eff_scheme, eff_host = _resolve_effective_scheme_and_host(
            "https",
            "evil.example:99999",
            {},
            "p17.example.com.au",
            False,
        )
        self.assertEqual(eff_scheme, "https")
        self.assertEqual(eff_host, "p17.example.com.au")

        # 4. P17-LOW-12: ASGI & WSGI do not read request body on suspicious callback path
        body_read_asgi = False

        async def _check_asgi_suspicious() -> int:
            async def downstream(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            mw = Pass23ASGIMiddleware(
                downstream,
                Pass23Config(
                    site_key="pk_live_py_p17",
                    secret_key="sk_live_py_p17_secret_1234",
                    trusted_geo_provider="cloudflare",
                    local_only=True,
                    fallback_policy=nz_policy,
                ),
            )
            events = []

            async def receive():
                nonlocal body_read_asgi
                body_read_asgi = True
                return {"type": "http.request", "body": b"pass_token=abc", "more_body": False}

            async def send(msg):
                events.append(msg)

            await mw(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/foo/../__23pass/callback",
                    "query_string": b"",
                    "scheme": "https",
                    "headers": [(b"host", b"p17.example.com.au"), (b"cf-ipcountry", b"NZ")],
                },
                receive,
                send,
            )
            return events[0]["status"]

        self.assertIn(asyncio.run(_check_asgi_suspicious()), (400, 401))
        self.assertFalse(body_read_asgi)


if __name__ == "__main__":
    unittest.main()
