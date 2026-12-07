import re
import os
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret-key")

from app import create_app


class FakeDocument:
    def __init__(self, record):
        self.record = record


class FakeCollection:
    def __init__(self):
        self.saved = []

    def add(self, record):
        self.saved.append(record)


class IPTraceTests(unittest.TestCase):
    def setUp(self):
        self.collection = FakeCollection()
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "WTF_CSRF_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "ADMIN_USERNAME": "test-admin",
                "ADMIN_PASSWORD_HASH": generate_password_hash("test-password"),
                "RATELIMIT_ENABLED": False,
            }
        )
        self.client = self.app.test_client()

    def test_lookup_requires_explicit_consent(self):
        response = self.client.post(
            "/lookup",
            data={"consent": ""},
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "8.8.8.8",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.collection.saved, [])

    @patch("app.get_firestore_client")
    @patch("app.lookup_ip")
    def test_consent_triggers_lookup_and_stores_validated_ipv4(self, lookup, firestore):
        lookup.return_value = {
            "country": "India",
            "country_code": "IN",
            "region": "Tamil Nadu",
            "city": "Chennai",
            "isp": "Example ISP",
            "organization": "Example Org",
            "asn": "AS123",
            "latitude": 13.08,
            "longitude": 80.27,
            "timezone": "Asia/Kolkata",
            "accuracy": "Approximate",
        }
        firestore.return_value.collection.return_value = self.collection
        response = self.client.post(
            "/lookup",
            data={"consent": "yes"},
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "8.8.8.8",
                "HTTP_X_FORWARDED_FOR": "1.1.1.1",
            },
        )
        self.assertEqual(response.status_code, 200)
        lookup.assert_called_once_with("8.8.8.8")
        self.assertEqual(self.collection.saved[0]["ip_version"], "IPv4")
        self.assertTrue(self.collection.saved[0]["consent"])
        self.assertIn("expires_at", self.collection.saved[0])

    @patch("app.get_firestore_client")
    @patch("app.lookup_ip")
    def test_consent_logs_ipv6_as_ipv6(self, lookup, firestore):
        lookup.return_value = {"country": "US", "latitude": 37.7, "longitude": -122.4}
        firestore.return_value.collection.return_value = self.collection
        response = self.client.post(
            "/lookup",
            data={"consent": "yes"},
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "2001:4860:4860::8888",
            },
        )
        self.assertEqual(response.status_code, 200)
        lookup.assert_called_once_with("2001:4860:4860::8888")
        self.assertEqual(self.collection.saved[0]["ip_version"], "IPv6")

    def test_missing_and_malformed_forwarded_ips_are_not_accepted(self):
        response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_X_FORWARDED_FOR": "1.1.1.1",
            },
        )
        self.assertIn(b"Unavailable", response.data)

        response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "not-an-ip",
                "HTTP_X_FORWARDED_FOR": "1.1.1.1",
            },
        )
        self.assertIn(b"Unavailable", response.data)

    @patch("app.get_firestore_client")
    @patch("app.lookup_ip")
    def test_lookup_rejects_missing_or_malformed_forwarded_ips(self, lookup, firestore):
        for headers in ({}, {"HTTP_CF_CONNECTING_IP": "not-an-ip"}):
            with self.subTest(headers=headers):
                environ = {
                    "REMOTE_ADDR": "173.245.48.1",
                    "HTTP_X_FORWARDED_FOR": "1.1.1.1",
                }
                environ.update(headers)
                response = self.client.post(
                    "/lookup",
                    data={"consent": "yes"},
                    environ_overrides=environ,
                )
                self.assertEqual(response.status_code, 302)
        lookup.assert_not_called()
        firestore.assert_not_called()
        self.assertEqual(self.collection.saved, [])

    def test_forwarded_ip_is_rejected_from_untrusted_peer(self):
        response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "8.8.8.8",
                "HTTP_CF_CONNECTING_IP": "1.1.1.1",
                "HTTP_X_FORWARDED_FOR": "9.9.9.9",
            },
        )
        self.assertIn(b"Unavailable", response.data)

    def test_loopback_peer_is_trusted_only_in_render_environment(self):
        local_response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "127.0.0.1",
                "HTTP_CF_CONNECTING_IP": "1.1.1.1",
            },
        )
        self.assertIn(b"Unavailable", local_response.data)

        render_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "WTF_CSRF_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "RATELIMIT_ENABLED": False,
                "RENDER_ENVIRONMENT": True,
            }
        )
        render_response = render_app.test_client().get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "127.0.0.1",
                "HTTP_CF_CONNECTING_IP": "1.1.1.1",
            },
        )
        self.assertIn(b"1.1.1.1", render_response.data)

    def test_private_forwarded_ip_is_not_accepted(self):
        response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "192.168.1.5",
            },
        )
        self.assertIn(b"Unavailable", response.data)

    def test_homepage_displays_validated_forwarded_ipv4_not_forged_xff(self):
        response = self.client.get(
            "/",
            environ_overrides={
                "REMOTE_ADDR": "173.245.48.1",
                "HTTP_CF_CONNECTING_IP": "1.1.1.1",
                "HTTP_X_FORWARDED_FOR": "9.9.9.9",
            },
        )
        self.assertIn(b"1.1.1.1", response.data)
        self.assertNotIn(b"9.9.9.9", response.data)
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")

    def test_admin_requires_authentication_and_login_works(self):
        self.assertEqual(self.client.get("/admin").status_code, 302)
        response = self.client.post(
            "/admin/login",
            data={"username": "test-admin", "password": "test-password"},
        )
        self.assertEqual(response.status_code, 302)
        with patch("app.get_firestore_client") as firestore:
            firestore.return_value.collection.return_value.stream.return_value = []
            self.assertEqual(self.client.get("/admin").status_code, 200)

    def test_https_admin_login_accepts_same_origin_referer(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "SESSION_COOKIE_SECURE": True,
                "ADMIN_USERNAME": "test-admin",
                "ADMIN_PASSWORD_HASH": generate_password_hash("test-password"),
                "RATELIMIT_ENABLED": False,
            }
        )
        client = app.test_client()
        login_page = client.get("/admin/login", base_url="https://localhost")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', login_page.data).group(1)
        response = client.post(
            "/admin/login",
            base_url="https://localhost",
            headers={"Referer": "https://localhost/admin/login"},
            data={
                "csrf_token": token.decode(),
                "username": "test-admin",
                "password": "test-password",
            },
        )
        self.assertEqual(response.status_code, 302)


if __name__ == "__main__":
    unittest.main()
