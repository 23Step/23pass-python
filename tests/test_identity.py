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

        # LOW-07 (Internal Pentest #6): Reject negative tolerance_seconds
        neg_ok, neg_reason = pass23.verify_webhook_signature(
            raw_body, header, secret, tolerance_seconds=-5, now_unix_seconds=ts
        )
        self.assertFalse(neg_ok)
        self.assertEqual(neg_reason, "timestamp_out_of_tolerance")

        # LOW-05 (Internal Pentest #8): Reject NaN / Inf / bool tolerance_seconds and hash raw binary bytes directly
        for bad_tol in (float("nan"), float("inf"), float("-inf"), True, False):
            tol_ok, tol_reason = pass23.verify_webhook_signature(
                raw_body, header, secret, tolerance_seconds=bad_tol, now_unix_seconds=ts
            )
            self.assertFalse(tol_ok)
            self.assertEqual(tol_reason, "timestamp_out_of_tolerance")

        non_utf8_bytes = b"\xff\xfe\x00\x80binary-webhook-body"
        bin_sig = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.".encode("ascii") + non_utf8_bytes,
            hashlib.sha256,
        ).hexdigest()
        bin_header = f"t={ts},v1={bin_sig}"
        bin_ok, bin_reason = pass23.verify_webhook_signature(
            non_utf8_bytes, bin_header, secret, now_unix_seconds=ts + 5
        )
        self.assertTrue(bin_ok)
        self.assertIsNone(bin_reason)

        ba_ok, ba_reason = pass23.verify_webhook_signature(
            bytearray(non_utf8_bytes), bin_header, secret, now_unix_seconds=ts + 5
        )
        self.assertTrue(ba_ok)
        self.assertIsNone(ba_reason)

        bin_bad_ok, bin_bad_reason = pass23.verify_webhook_signature(
            non_utf8_bytes + b"\x01", bin_header, secret, now_unix_seconds=ts + 5
        )
        self.assertFalse(bin_bad_ok)
        self.assertEqual(bin_bad_reason, "signature_mismatch")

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

    def test_empty_list_fields_sent_verbatim_med11(self):
        captured = []

        def fake_urlopen(req, timeout=10.0):
            captured.append(json.loads(req.data.decode("utf-8")) if req.data else None)
            return _FakeHttpResponse({"id": "ids_py_empty", "status": "requires_input"})

        with patch("pass23.identity._SAFE_URL_OPENER.open", side_effect=fake_urlopen):
            pass23.create_identity_session(
                secret_key="sk_live_py_123456",
                allowed_countries=[],
                allowed_physical_countries=[],
                allowed_ip_ranges=[],
                ip_allowlist=[],
                required_scopes=[],
            )
            pass23.create_identity_session(
                secret_key="sk_live_py_123456",
                allowed_ip_ranges=["203.0.113.0/24"],
                ip_allowlist=["198.51.100.10"],
            )
            pass23.create_identity_session(
                secret_key="sk_live_py_123456",
            )

        self.assertEqual(captured[0]["allowed_countries"], [])
        self.assertEqual(captured[0]["allowed_physical_countries"], [])
        self.assertEqual(captured[0]["allowed_ip_ranges"], [])
        self.assertEqual(captured[0]["ip_allowlist"], [])
        self.assertEqual(captured[0]["required_scopes"], [])
        self.assertEqual(captured[1]["allowed_ip_ranges"], ["203.0.113.0/24"])
        self.assertEqual(captured[1]["ip_allowlist"], ["198.51.100.10"])
        self.assertNotIn("allowed_countries", captured[2])
        self.assertNotIn("allowed_physical_countries", captured[2])
        self.assertNotIn("allowed_ip_ranges", captured[2])
        self.assertNotIn("ip_allowlist", captured[2])
        self.assertNotIn("required_scopes", captured[2])

    def test_internal_pentest_11_low08_webhook_timestamp_and_secret_trim(self):
        raw_body = b'{"id":"evt_py_low08","type":"identity.session.verified"}'
        secret = "whsec_py_low08_secret_123456"
        ts = 1_790_000_000
        sig_hex = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.".encode("utf-8") + raw_body,
            hashlib.sha256,
        ).hexdigest()

        # Duplicate t= rejected
        dup_ok, dup_reason = pass23.verify_webhook_signature(
            raw_body=raw_body,
            signature_header=f"t={ts},t={ts},v1={sig_hex}",
            webhook_secret=secret,
            now_unix_seconds=ts + 5,
        )
        self.assertFalse(dup_ok)
        self.assertEqual(dup_reason, "malformed_signature_header")

        # Overlong (>12 digits) or non-ASCII/non-digit t= rejected
        for bad_ts in ("1234567890123", f"{ts}abc", f"+{ts}"):
            bad_ok, bad_reason = pass23.verify_webhook_signature(
                raw_body=raw_body,
                signature_header=f"t={bad_ts},v1={sig_hex}",
                webhook_secret=secret,
                now_unix_seconds=ts + 5,
            )
            self.assertFalse(bad_ok)
            self.assertEqual(bad_reason, "malformed_signature_header")

        # Leading/trailing whitespace in webhook_secret is trimmed consistently
        trimmed_ok, trimmed_reason = pass23.verify_webhook_signature(
            raw_body=raw_body,
            signature_header=f"t={ts},v1={sig_hex}",
            webhook_secret=f"  {secret}\n",
            now_unix_seconds=ts + 5,
        )
        self.assertTrue(trimmed_ok)
        self.assertIsNone(trimmed_reason)


if __name__ == "__main__":
    unittest.main()
