import asyncio
import json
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
        self.assertEqual(seen_sdk_headers[0], "pass23-python/2.1.0")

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


if __name__ == "__main__":
    unittest.main()
