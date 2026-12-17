import asyncio
import json
import time
import unittest
import urllib.parse
from io import BytesIO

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

        # Callback sets 30-day cookie
        ctx, resp = guard.evaluate(
            method="POST", path="/__23pass/callback", query_string="", scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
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

        # Overseas Australian verifying from PL can browse from PL (no redirect loop), but PL->RU jump revokes
        ctx, resp = guard.evaluate(
            method="POST", path="/__23pass/callback", query_string="", scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "PL"},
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

        # 3. Legitimate lite_sms callback cookie passes /lite/* but is rejected on standard /admin/*
        ctx, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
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
        _, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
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

        # 2. strong_id_sms_bank satisfies /strong/*
        _, resp = guard.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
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

        # 5. IP CIDR allowlist allows trusted office CIDR
        ctx, resp = guard.evaluate(
            method="GET",
            path="/vault/keys",
            query_string="",
            scheme="https",
            host="portal.example.com.au",
            headers={"CF-Connecting-IP": "203.0.113.42", "Accept": "text/html"},
        )
        self.assertIsNone(resp)
        self.assertEqual(ctx.decision, "ip_allowlist")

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
        self.assertEqual(seen_sdk_headers[0], "pass23-python/2.2.0")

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

        # Local http://localhost still accepts 23pass_session
        ctx_local, resp_local = guard.evaluate(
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
        now_before = int(time.time())
        _, cb_default = guard_default.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="transfers.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU"},
            body_bytes=b"pass_token=tok_py_zero&next=%2Ftransfers%2Fnew",
        )
        self.assertIsNotNone(cb_default)
        self.assertEqual(cb_default[0], 303)
        set_cookie = dict((k.lower(), v) for k, v in cb_default[1])["set-cookie"]
        self.assertIn("__Host-23pass_session=v2py.", set_cookie)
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
        now_custom = int(time.time())
        _, cb_custom = guard_custom.evaluate(
            method="POST",
            path="/__23pass/callback",
            query_string="",
            scheme="https",
            host="transfers.example.com.au",
            headers={"Content-Type": "application/x-www-form-urlencoded", "CF-IPCountry": "AU"},
            body_bytes=b"pass_token=tok_py_zero&next=%2Ftransfers%2Fnew",
        )
        set_cookie_custom = dict((k.lower(), v) for k, v in cb_custom[1])["set-cookie"]
        self.assertNotIn("Max-Age=", set_cookie_custom)
        raw_custom = set_cookie_custom.split(";", 1)[0].split("=", 1)[1]
        claims_custom = guard_custom._verify_cookie(raw_custom, "transfers.example.com.au")
        self.assertIsNotNone(claims_custom)
        self.assertGreaterEqual(claims_custom["exp"] - now_custom, 295)
        self.assertLessEqual(claims_custom["exp"] - now_custom, 305)


if __name__ == "__main__":
    unittest.main()
