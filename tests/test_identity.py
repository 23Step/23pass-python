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

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            created = pass23.create_identity_session(
                secret_key="sk_live_py_123456",
                type="document_selfie",
                min_age=18,
                return_url="https://app.example.com.au/done",
                dvs_mode="if_available",
            )
            self.assertEqual(created["id"], "ids_py_01")
            self.assertEqual(captured[0]["method"], "POST")
            self.assertEqual(captured[0]["auth"], "Bearer sk_live_py_123456")
            self.assertEqual(
                captured[0]["body"]["options"], {"dvs_check": {"mode": "if_available"}}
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


if __name__ == "__main__":
    unittest.main()
