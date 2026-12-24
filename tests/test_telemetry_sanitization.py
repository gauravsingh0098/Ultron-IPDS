import unittest

from altron.telemetry_sanitization import payload_metadata, payload_storage_marker, safe_http_path


class PayloadSanitizationTests(unittest.TestCase):
    def test_empty_payload_has_no_fingerprint(self):
        self.assertEqual(
            payload_metadata(""),
            {"payload_bytes": 0, "payload_sha256": None},
        )
        self.assertEqual(payload_storage_marker(""), "")

    def test_payload_metadata_is_stable_and_does_not_retain_content(self):
        payload = (
            "POST /login HTTP/1.1\r\n"
            "Authorization: Bearer super-secret-token\r\n"
            "Cookie: session=private-session\r\n\r\n"
            "password=hunter2"
        )
        metadata = payload_metadata(payload)
        marker = payload_storage_marker(payload)

        self.assertEqual(metadata["payload_bytes"], len(payload.encode("utf-8")))
        self.assertEqual(len(metadata["payload_sha256"]), 64)
        self.assertIn("payload omitted", marker)
        self.assertIn(metadata["payload_sha256"], marker)
        for secret in ("super-secret-token", "private-session", "hunter2", "Authorization"):
            self.assertNotIn(secret, marker)

    def test_http_path_drops_query_and_fragment_secrets(self):
        self.assertEqual(
            safe_http_path("/login?token=private#fragment"),
            "/login",
        )
        self.assertEqual(len(safe_http_path("/" + "a" * 3000)), 2048)

    def test_bytes_payload_uses_exact_byte_length(self):
        payload = b"\x00\xffsensitive"
        metadata = payload_metadata(payload)
        self.assertEqual(metadata["payload_bytes"], len(payload))
        self.assertEqual(len(metadata["payload_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
