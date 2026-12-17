import base64
import json
import time
import unittest
import urllib.parse

from pass23 import (
    build_login_url,
    create_login_request,
    exchange_login_code,
    fetch_login_userinfo,
    generate_pkce_pair,
)


def _fake_jwt(header: dict, payload: dict) -> str:
    def b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{b64(header)}.{b64(payload)}.fakesignature"


class TestPass23Login(unittest.TestCase):
    def test_pkce_and_authorize_url(self) -> None:
        pkce = generate_pkce_pair()
        self.assertEqual(pkce.code_challenge_method, "S256")
        self.assertGreaterEqual(len(pkce.code_verifier), 43)
        self.assertEqual(len(pkce.code_challenge), 43)

        req = create_login_request(
            client_id="p23oidc_py_app",
            redirect_uri="https://py.example.com.au/callback",
            min_strength="standard",
        )
        parsed = urllib.parse.urlparse(req.authorize_url)
        qs = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "auth.23pass.com")
        self.assertEqual(parsed.path, "/oidc/authorize")
        self.assertEqual(qs["client_id"], ["p23oidc_py_app"])
        self.assertEqual(qs["scope"], ["openid profile pass23:assurance"])
        self.assertEqual(qs["acr_values"], ["urn:23pass:strength:standard"])
        self.assertEqual(qs["code_challenge_method"], ["S256"])
        self.assertEqual(qs["state"], [req.state])
        self.assertEqual(qs["nonce"], [req.nonce])

        custom_url = build_login_url(
            client_id="p23oidc_py_app",
            redirect_uri="https://py.example.com.au/cb",
            code_challenge="chal_123",
            state="st_123",
            scope="profile",
        )
        self.assertEqual(
            urllib.parse.parse_qs(urllib.parse.urlparse(custom_url).query)["scope"],
            ["openid profile"],
        )

    def test_exchange_login_code_and_userinfo(self) -> None:
        now = int(time.time())
        id_token = _fake_jwt(
            {"alg": "RS256", "typ": "JWT", "kid": "oidc-1"},
            {
                "iss": "https://auth.23pass.com",
                "sub": "p23_pairwise_py_1",
                "aud": "p23oidc_py_app",
                "iat": now,
                "exp": now + 3600,
                "nonce": "nonce_abc",
                "acr": "urn:23pass:strength:standard",
                "amr": ["hwk", "sms", "idv"],
                "kyc_verified": True,
                "kyc_strength": "standard",
                "kyc_lane": "default_id_sms",
                "country": "AU",
                "verified_factors": ["passkey", "sms", "au_id"],
            },
        )
        seen_headers = {}

        def fake_post(url: str, body: bytes, headers: dict, _timeout: float):
            self.assertEqual(url, "https://auth.23pass.com/oidc/token")
            seen_headers.update(headers)
            params = urllib.parse.parse_qs(body.decode("utf-8"))
            self.assertEqual(params["grant_type"], ["authorization_code"])
            self.assertEqual(params["code"], ["code_xyz"])
            self.assertEqual(params["code_verifier"], ["ver_xyz"])
            payload = {
                "access_token": "p23at_py_token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": id_token,
                "scope": "openid profile pass23:assurance",
            }
            return 200, json.dumps(payload).encode("utf-8")

        result = exchange_login_code(
            client_id="p23oidc_py_app",
            client_secret="p23sec_py",
            code="code_xyz",
            redirect_uri="https://py.example.com.au/callback",
            code_verifier="ver_xyz",
            expected_nonce="nonce_abc",
            min_strength="standard",
            now_ts=now,
            http_post=fake_post,
        )
        expected_basic = base64.b64encode(b"p23oidc_py_app:p23sec_py").decode("ascii")
        self.assertEqual(seen_headers["Authorization"], f"Basic {expected_basic}")
        self.assertEqual(result.claims.sub, "p23_pairwise_py_1")
        self.assertEqual(result.claims.kyc_strength, "standard")
        self.assertEqual(result.claims.country, "AU")

        # Rejects insufficient strength
        with self.assertRaisesRegex(ValueError, "does not meet required 'strong'"):
            exchange_login_code(
                client_id="p23oidc_py_app",
                code="code_xyz",
                redirect_uri="https://py.example.com.au/callback",
                code_verifier="ver_xyz",
                min_strength="strong",
                now_ts=now,
                http_post=fake_post,
            )

        # Rejects nonce mismatch
        with self.assertRaisesRegex(ValueError, "nonce mismatch"):
            exchange_login_code(
                client_id="p23oidc_py_app",
                code="code_xyz",
                redirect_uri="https://py.example.com.au/callback",
                code_verifier="ver_xyz",
                expected_nonce="wrong",
                now_ts=now,
                http_post=fake_post,
            )

        def fake_get(url: str, headers: dict, _timeout: float):
            self.assertEqual(url, "https://auth.23pass.com/oidc/userinfo")
            self.assertEqual(headers["Authorization"], "Bearer p23at_py_token")
            return 200, json.dumps({"sub": "p23_pairwise_py_1", "kyc_verified": True}).encode("utf-8")

        info = fetch_login_userinfo(access_token=result.access_token, http_get=fake_get)
        self.assertEqual(info["sub"], "p23_pairwise_py_1")


if __name__ == "__main__":
    unittest.main()
