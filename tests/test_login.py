import base64
import hashlib
import json
import time
import unittest
import urllib.parse

from pass23 import (
    build_login_url,
    clear_login_jwks_cache,
    create_login_request,
    exchange_login_code,
    fetch_login_userinfo,
    generate_pkce_pair,
    verify_login_id_token,
)

# Throwaway test-only RSA-2048 keypair fixture (never used in production)
_TEST_RSA_N = (
    "th-wcRYfns8e0m1iNCZiNTX0Q3ZeSo3EOzMmYK8JwHJz3D2aa-TfMkQg8CjMkFnvgcwUB2WIJcacmRd9kPcU8UPaDOOZOPW--"
    "A11Vsk3eCOxkR9g9YlI-v0C--3p48vfZX_53GOdHoFk5bhQT1Jh-aMKopSEdJyv7fit7vJxR1ED1MCyqNm2Gw_ZfkaGi25N67"
    "3048R6ibzI9aRGFssVP8kS-vEjcu45WmrwWBDAzawh6wEJ8QyG7rR-z37_y8ncgMnH1Z-qF6mGfqBCiuHj8CpKR6Hni2VBe41"
    "PRSPef-55UWhq5g3UUnj3uPgwQpI8T3dthzlCy89cx7d0x0pHmw"
)
_TEST_RSA_E = "AQAB"
_TEST_RSA_D = (
    "CDEYTgERWDxRH5fp8RYoGEqeYdZvwU_rgdorVL5d_h9nx-h0pK7wilTdwmk8--H_thZIcSWHYGObMZhvGArB3cqptfPnm9QTf"
    "4BjeCbboHZcJOUeoFl8REXTHe_PZstwKrzJ4uuo6orzAqr6rPnnDEQU7pRaYA0xxwHTf2O9f3HS18YYa9oi-v2nwoAS0ccUsP"
    "dm1N_QPeuJZD6VoyYYgtVtv-fUhJAhP2XFyntke1w78NGdCUy-iFHCyxJIIDQaSLc3FBhBO3ExbrzL3gwcC36Qq4oh4yKy16H"
    "87f9BFJLEsBCjLPmTBe8NgStz2njX-fJmBraJuzi0gloWGeKOqQ"
)
_RS256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode((s + "=" * (-len(s) % 4)).encode("ascii"))


def _sign_rs256_jwt(header: dict, payload: dict) -> str:
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    n = int.from_bytes(_b64url_decode(_TEST_RSA_N), "big")
    d = int.from_bytes(_b64url_decode(_TEST_RSA_D), "big")
    k = (n.bit_length() + 7) // 8
    digest_info = _RS256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    em = b"\x00\x01" + (b"\xff" * (k - len(digest_info) - 3)) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def _test_jwks(kid: str = "oidc-1") -> dict:
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "use": "sig",
                "alg": "RS256",
                "n": _TEST_RSA_N,
                "e": _TEST_RSA_E,
            }
        ]
    }


class TestPass23Login(unittest.TestCase):
    def setUp(self) -> None:
        clear_login_jwks_cache()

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
        id_token = _sign_rs256_jwt(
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
        jwks_bytes = json.dumps(_test_jwks("oidc-1")).encode("utf-8")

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

        def fake_jwks_get(url: str, _headers: dict, _timeout: float):
            self.assertEqual(url, "https://auth.23pass.com/.well-known/oidc-jwks.json")
            return 200, jwks_bytes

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
            http_get=fake_jwks_get,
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
                http_get=fake_jwks_get,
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
                http_get=fake_jwks_get,
            )

        def fake_get(url: str, headers: dict, _timeout: float):
            self.assertEqual(url, "https://auth.23pass.com/oidc/userinfo")
            self.assertEqual(headers["Authorization"], "Bearer p23at_py_token")
            return 200, json.dumps({"sub": "p23_pairwise_py_1", "kyc_verified": True}).encode("utf-8")

        info = fetch_login_userinfo(access_token=result.access_token, http_get=fake_get)
        self.assertEqual(info["sub"], "p23_pairwise_py_1")

    def test_rs256_signature_nbf_azp_and_https_enforcement(self) -> None:
        now = int(time.time())
        base_claims = {
            "iss": "https://auth.23pass.com",
            "sub": "p23_user_sec",
            "aud": "p23oidc_sec",
            "iat": now,
            "exp": now + 600,
            "kyc_verified": True,
            "kyc_strength": "strong",
            "kyc_lane": "strong_id_sms_bank",
            "country": "AU",
        }
        valid_tok = _sign_rs256_jwt({"alg": "RS256", "kid": "oidc-sec"}, base_claims)
        jwks = _test_jwks("oidc-sec")

        # Tampered signature fails cryptographic verification
        parts = valid_tok.split(".")
        bad_sig_tok = f"{parts[0]}.{parts[1]}.AAAA"
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            verify_login_id_token(bad_sig_tok, client_id="p23oidc_sec", now_ts=now, jwks=jwks)

        # Tampered payload fails cryptographic verification
        tampered_payload = _b64url_encode(
            json.dumps({**base_claims, "sub": "p23_admin"}).encode("utf-8")
        )
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            verify_login_id_token(
                f"{parts[0]}.{tampered_payload}.{parts[2]}",
                client_id="p23oidc_sec",
                now_ts=now,
                jwks=jwks,
            )

        # Future nbf rejected
        nbf_tok = _sign_rs256_jwt({"alg": "RS256", "kid": "oidc-sec"}, {**base_claims, "nbf": now + 120})
        with self.assertRaisesRegex(ValueError, "not yet valid"):
            verify_login_id_token(nbf_tok, client_id="p23oidc_sec", now_ts=now, jwks=jwks)

        # Multi-audience requires matching azp
        multi_aud_no_azp = _sign_rs256_jwt(
            {"alg": "RS256", "kid": "oidc-sec"},
            {**base_claims, "aud": ["p23oidc_sec", "other_app"]},
        )
        with self.assertRaisesRegex(ValueError, "azp"):
            verify_login_id_token(multi_aud_no_azp, client_id="p23oidc_sec", now_ts=now, jwks=jwks)

        multi_aud_ok = _sign_rs256_jwt(
            {"alg": "RS256", "kid": "oidc-sec"},
            {**base_claims, "aud": ["p23oidc_sec", "other_app"], "azp": "p23oidc_sec"},
        )
        verified = verify_login_id_token(multi_aud_ok, client_id="p23oidc_sec", now_ts=now, jwks=jwks)
        self.assertEqual(verified.sub, "p23_user_sec")

        # Non-HTTPS auth_origin rejected (except localhost)
        with self.assertRaisesRegex(ValueError, "https://"):
            build_login_url(
                client_id="p23oidc_sec",
                redirect_uri="https://app.example.com.au/cb",
                code_challenge="chal",
                state="st",
                auth_origin="http://evil.example.com",
            )

    def test_hardware_key_email_and_records_match_claims(self) -> None:
        now = int(time.time())
        hwk_req = create_login_request(
            client_id="p23oidc_4fa",
            redirect_uri="https://bank.example.com.au/cb",
            scope="openid profile email pass23:assurance",
            min_strength="strong",
            require_hardware_key=True,
        )
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(hwk_req.authorize_url).query)
        self.assertEqual(qs["scope"], ["openid profile email pass23:assurance"])
        self.assertEqual(qs["acr_values"], ["urn:23pass:strength:strong:hwk"])

        aal3_url = build_login_url(
            client_id="p23oidc_4fa",
            redirect_uri="https://bank.example.com.au/cb",
            code_challenge="chal",
            state="st",
            require_hardware_key=True,
        )
        self.assertEqual(
            urllib.parse.parse_qs(urllib.parse.urlparse(aal3_url).query)["acr_values"],
            ["urn:23pass:aal:3"],
        )

        jwks = _test_jwks("oidc-4fa")
        no_hwk = _sign_rs256_jwt(
            {"alg": "RS256", "kid": "oidc-4fa"},
            {
                "iss": "https://auth.23pass.com",
                "sub": "p23_no_hwk",
                "aud": "p23oidc_4fa",
                "iat": now,
                "exp": now + 600,
                "kyc_verified": True,
                "kyc_strength": "strong",
                "hardware_key_verified": False,
                "records_match_status": "match",
                "country": "AU",
            },
        )
        with self.assertRaisesRegex(ValueError, "hardware_key_verified"):
            verify_login_id_token(
                no_hwk,
                client_id="p23oidc_4fa",
                require_hardware_key=True,
                now_ts=now,
                jwks=jwks,
            )

        with_hwk_email = _sign_rs256_jwt(
            {"alg": "RS256", "kid": "oidc-4fa"},
            {
                "iss": "https://auth.23pass.com",
                "sub": "p23_4fa_user",
                "aud": "p23oidc_4fa",
                "iat": now,
                "exp": now + 600,
                "acr": "urn:23pass:strength:strong:hwk",
                "kyc_verified": True,
                "kyc_strength": "strong",
                "hardware_key_verified": True,
                "records_match_status": "match",
                "country": "AU",
                "email": "alice@bank.example.com.au",
                "email_verified": True,
            },
        )
        claims = verify_login_id_token(
            with_hwk_email,
            client_id="p23oidc_4fa",
            min_strength="strong",
            require_hardware_key=True,
            now_ts=now,
            jwks=jwks,
        )
        self.assertTrue(claims.hardware_key_verified)
        self.assertEqual(claims.records_match_status, "match")
        self.assertEqual(claims.email, "alice@bank.example.com.au")
        self.assertIs(claims.email_verified, True)


if __name__ == "__main__":
    unittest.main()
