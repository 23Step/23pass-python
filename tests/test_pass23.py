import asyncio
import base64
import json
import time
import unittest
import urllib.error
import urllib.parse
from io import BytesIO
from typing import Any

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
            if req.full_url.endswith("/api/v1/verify"):
                return _FakeResp({"valid": True, "user_id": "usr_py_1", "country": "AU", "kyc_lane": "default_id_sms"})
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        guard = Pass23Guard(
            Pass23Config(site_key="pk_live_py", secret_key="sk_live_py_secret"),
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

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-sec-v1"'})
            if req.full_url.endswith("/api/v1/verify"):
                body = json.loads(req.data.decode("utf-8"))
                seen_required_strengths.append(body.get("required_strength"))
                return _FakeResp(verify_payloads[body["token"]], 200)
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

        def fake_opener(req, timeout=3):
            if req.full_url.endswith("/api/v1/policy"):
                return _FakeResp(policy, 200, {"ETag": '"py-bank-v1"'})
            if req.full_url.endswith("/api/v1/verify"):
                body = json.loads(req.data.decode("utf-8"))
                return _FakeResp(verify_payloads[body["token"]], 200)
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
        self.assertEqual(resp_probe[0], 403)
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

        # Forged probe falls through to normal 403 callback handling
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
        self.assertEqual(resp_bad[0], 403)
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
        self.assertIn("__Host-23pass_session=v3py.", set_cookie)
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
        _, cb_resp = guard.evaluate(
            method="GET",
            path="/__23pass/callback",
            query_string="pass_token=tok_1&next=%2F%5Cevil.com",
            scheme="https",
            host="mw.example.com.au",
            headers={"CF-IPCountry": "AU", "Cookie": mw_state_cookie},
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

        payload_b64 = base64.urlsafe_b64encode(json.dumps({"kyc_lane": "default_id_biometric"}).encode("utf-8")).rstrip(b"=").decode("ascii")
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


if __name__ == "__main__":
    unittest.main()
