import hashlib
import hmac
import json
import unittest
from unittest.mock import patch

import pass23


class _FakeHttpResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestPass23Identity(unittest.TestCase):
    def test_create_get_cancel_redact_identity_session(self):
        captured = []

        def fake_urlopen(req, timeout=10.0):
            captured.append(
                {
                    "url": req.full_url,
                    "method": req.get_method(),
                    "auth": req.get_header("Authorization"),
                    "body": json.loads(req.data.decode("utf-8")) if req.data else None,
                }
            )
            return _FakeHttpResponse(
                {
                    "id": "ids_py_01",
                    "object": "identity.verification_session",
                    "status": "canceled" if req.full_url.endswith("/cancel") else "requires_input",
                    "client_secret": "ids_sec_py",
                    "url": "https://auth.23pass.com/id/ids_py_01?client_secret=ids_sec_py",
                }
            )

        with patch("pass23.identity._SAFE_URL_OPENER.open", side_effect=fake_urlopen):
            created = pass23.create_identity_session(
                secret_key="sk_live_py_123456",
                type="document_selfie",
                min_age=18,
                require_medicare=True,
                max_id_age_days=180,
                dvs_consent={
                    "version": "2026-01",
                    "recipient_name": "23AML Pty Ltd",
                    "purpose": "AUSTRAC Tranche 2 DVS verification",
                },
                disclosed_claims_ttl_minutes=30,
                expected_pairwise_sub="p23id_0123456789abcdef0123456789ab",
                return_url="https://app.example.com.au/done",
                allowed_physical_countries=["au", "nz"],
                options={"allow_returning_passkey": True},
            )
            self.assertEqual(created["id"], "ids_py_01")
            self.assertEqual(captured[0]["method"], "POST")
            self.assertEqual(captured[0]["auth"], "Bearer sk_live_py_123456")
            self.assertEqual(captured[0]["body"]["require_medicare"], True)
            self.assertEqual(captured[0]["body"]["max_id_age_days"], 180)
            self.assertEqual(
                captured[0]["body"]["dvs_consent"]["recipient_name"], "23AML Pty Ltd"
            )
            self.assertEqual(captured[0]["body"]["disclosed_claims_ttl_minutes"], 30)
            self.assertEqual(
                captured[0]["body"]["expected_pairwise_sub"],
                "p23id_0123456789abcdef0123456789ab",
            )
            self.assertEqual(
                captured[0]["body"]["allowed_physical_countries"],
                ["au", "nz"],
            )
            self.assertEqual(
                captured[0]["body"]["options"],
                {"allow_returning_passkey": True},
            )

            fetched = pass23.get_identity_session(
                secret_key="sk_live_py_123456", session_id="ids_py_01"
            )
            self.assertEqual(fetched["id"], "ids_py_01")

            canceled = pass23.cancel_identity_session(
                secret_key="sk_live_py_123456", session_id="ids_py_01"
            )
            self.assertEqual(canceled["status"], "canceled")

            pass23.redact_identity_session(
                secret_key="sk_live_py_123456", session_id="ids_py_01"
            )
            self.assertEqual(len(captured), 4)

    def test_verify_webhook_signature(self):
        raw_body = json.dumps({"id": "evt_id_py", "type": "identity.session.verified"})
        secret = "whsec_23p_py_secret"
        ts = 1765000000
        sig_hex = hmac.new(
            secret.encode("utf-8"), f"{ts}.{raw_body}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        header = f"t={ts},v1={sig_hex}"

        ok, reason = pass23.verify_webhook_signature(
            raw_body, header, secret, now_unix_seconds=ts + 10
        )
        self.assertTrue(ok)
        self.assertIsNone(reason)

        # Unicode superscript digits in timestamp must fail cleanly without ValueError
        ok_unicode, reason_unicode = pass23.verify_webhook_signature(
            raw_body, f"t=176500000\u00b2,v1={sig_hex}", secret, now_unix_seconds=ts + 10
        )
        self.assertFalse(ok_unicode)
        self.assertIsNotNone(reason_unicode)

        bad_ok, bad_reason = pass23.verify_webhook_signature(
            raw_body + "x", header, secret, now_unix_seconds=ts + 10
        )
        self.assertFalse(bad_ok)
        self.assertEqual(bad_reason, "signature_mismatch")

        stale_ok, stale_reason = pass23.verify_webhook_signature(
            raw_body, header, secret, now_unix_seconds=ts + 900
        )
        self.assertFalse(stale_ok)
        self.assertEqual(stale_reason, "timestamp_out_of_tolerance")

        # LOW-13: Reject non-64-hex v1 values and cap v1 signatures at 8
        non_hex_ok, non_hex_reason = pass23.verify_webhook_signature(
            raw_body, f"t={ts},v1=not-a-64-hex-signature", secret, now_unix_seconds=ts + 10
        )
        self.assertFalse(non_hex_ok)
        self.assertEqual(non_hex_reason, "malformed_signature_header")

        decoy = "0" * 64
        nine_sigs = f"t={ts}," + ",".join([f"v1={decoy}"] * 8) + f",v1={sig_hex}"
        capped_ok, capped_reason = pass23.verify_webhook_signature(
            raw_body, nine_sigs, secret, now_unix_seconds=ts + 10
        )
        self.assertFalse(capped_ok)
        self.assertEqual(capped_reason, "signature_mismatch")

        eight_sigs = f"t={ts}," + ",".join([f"v1={decoy}"] * 7) + f",v1={sig_hex}"
        within_cap_ok, within_cap_reason = pass23.verify_webhook_signature(
            raw_body, eight_sigs, secret, now_unix_seconds=ts + 10
        )
        self.assertTrue(within_cap_ok)
        self.assertIsNone(within_cap_reason)

    def test_identity_api_rejects_insecure_origin(self):
        with self.assertRaises(ValueError):
            pass23.create_identity_session(
                secret_key="sk_live_py_123456",
                api_origin="http://evil.example.com",
            )
        with self.assertRaises(ValueError):
            pass23.get_identity_session(
                secret_key="sk_live_py_123456",
                session_id="ids_py_01",
                api_origin="file:///etc/passwd",
            )


if __name__ == "__main__":
    unittest.main()
