import datetime as dt
import gc
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import server
from collectors.wireguard import parse_dump


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = Path(self.temp.name) / "usage.sqlite3"
        self.patcher_db = patch.object(server, "DB_PATH", self.db_path)
        self.patcher_password = patch.object(server, "ADMIN_PASSWORD", "a-test-password-long-enough")
        self.patcher_token = patch.object(server, "INGEST_TOKEN", "test-token")
        self.patcher_billing = patch.object(server, "BILLING_MODE", "disabled")
        self.patcher_smtp_host = patch.object(server, "SMTP_HOST", "smtp.example.test")
        self.patcher_smtp_user = patch.object(server, "SMTP_USER", "mail-user")
        self.patcher_smtp_password = patch.object(server, "SMTP_PASSWORD", "mail-password")
        self.patcher_smtp_from = patch.object(server, "SMTP_FROM", "no-reply@netnest.example")
        self.patcher_public_url = patch.object(server, "PUBLIC_BASE_URL", "https://netnest.example")
        self.patcher_smtp_send = patch.object(server, "send_smtp_email")
        self.patcher_db.start()
        self.patcher_password.start()
        self.patcher_token.start()
        self.patcher_billing.start()
        self.patcher_smtp_host.start()
        self.patcher_smtp_user.start()
        self.patcher_smtp_password.start()
        self.patcher_smtp_from.start()
        self.patcher_public_url.start()
        self.patcher_smtp_send.start()
        server.sessions.clear()
        server.session_accounts.clear()
        server.signup_attempts.clear()
        server.login_attempts.clear()
        server.initialize_db()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)
        gc.collect()
        self.patcher_token.stop()
        self.patcher_billing.stop()
        self.patcher_smtp_send.stop()
        self.patcher_public_url.stop()
        self.patcher_smtp_from.stop()
        self.patcher_smtp_password.stop()
        self.patcher_smtp_user.stop()
        self.patcher_smtp_host.stop()
        self.patcher_password.stop()
        self.patcher_db.stop()
        server.sessions.clear()
        server.session_accounts.clear()
        server.signup_attempts.clear()
        self.temp.cleanup()

    def call(self, path, method="GET", body=None, headers=None, authenticated=True):
        payload = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.base + path, data=payload, method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            response = self.opener.open(request)
        except urllib.error.HTTPError as error:
            response = error
        return response.code, json.loads(response.read() or b"{}"), response.headers

    def sign_in(self):
        code, _, _ = self.call("/api/login", "POST", {"password": "a-test-password-long-enough"})
        self.assertEqual(code, 200)

    def test_device_manual_usage_dashboard_and_delete(self):
        code, _, _ = self.call("/api/devices", "POST", {"name": "Tablet", "category": "Tablet"})
        self.assertEqual(code, 401)
        self.sign_in()
        code, device, _ = self.call("/api/devices", "POST", {"name": "Tablet", "category": "Tablet"})
        self.assertEqual(code, 201)
        today = dt.date.today().isoformat()
        code, _, _ = self.call(
            "/api/usage", "POST",
            {"device_id": device["id"], "day": today, "download_bytes": 3_000_000, "upload_bytes": 500_000},
        )
        self.assertEqual(code, 201)
        code, dashboard, _ = self.call("/api/dashboard")
        self.assertEqual(code, 200)
        self.assertEqual(dashboard["total_bytes"], 3_500_000)
        self.assertEqual(dashboard["devices"][0]["download_bytes"], 3_000_000)
        code, _, _ = self.call(f"/api/devices/{device['id']}", "DELETE")
        self.assertEqual(code, 200)
        self.assertEqual(self.call("/api/dashboard")[1]["total_bytes"], 0)

    def test_wireguard_cumulative_counters_are_recorded_as_deltas(self):
        self.sign_in()
        key = "A" * 43 + "="
        code, device, _ = self.call("/api/devices", "POST", {"name": "Phone", "wg_public_key": key})
        self.assertEqual(code, 201)
        header = {"Authorization": "Bearer test-token"}
        first = {"peers": [{"public_key": key, "rx_bytes": 1000, "tx_bytes": 4000}]}
        second = {"peers": [{"public_key": key, "rx_bytes": 1600, "tx_bytes": 6000}]}
        self.assertEqual(self.call("/api/collect/wireguard", "POST", first, header)[0], 200)
        self.assertEqual(self.call("/api/collect/wireguard", "POST", second, header)[0], 200)
        dashboard = self.call("/api/dashboard")[1]
        self.assertEqual(dashboard["devices"][0]["id"], device["id"])
        self.assertEqual(dashboard["total_upload_bytes"], 1600)
        self.assertEqual(dashboard["total_download_bytes"], 6000)

    def test_wireguard_collection_requires_token_and_valid_values(self):
        code, _, _ = self.call("/api/collect/wireguard", "POST", {"peers": []})
        self.assertEqual(code, 401)
        self.sign_in()
        key = "B" * 43 + "="
        self.call("/api/devices", "POST", {"name": "Phone", "wg_public_key": key})
        code, _, _ = self.call(
            "/api/collect/wireguard", "POST",
            {"peers": [{"public_key": key, "rx_bytes": -1, "tx_bytes": 4}]},
            {"Authorization": "Bearer test-token"},
        )
        self.assertEqual(code, 400)

    def test_login_sets_http_only_same_site_cookie(self):
        code, _, headers = self.call("/api/login", "POST", {"password": "a-test-password-long-enough"})
        self.assertEqual(code, 200)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_free_plan_is_default_and_checkout_does_not_fake_a_payment(self):
        self.sign_in()
        code, plan, _ = self.call("/api/plan")
        self.assertEqual(code, 200)
        self.assertFalse(plan["ad_free"])
        code, result, _ = self.call("/api/billing/checkout", "POST", {})
        self.assertEqual(code, 503)
        self.assertEqual(result["code"], "billing_not_configured")
        self.assertFalse(self.call("/api/plan")[1]["ad_free"])

    def test_adsense_config_is_public_but_disabled_without_valid_ids(self):
        code, result, _ = self.call("/api/ads/config", authenticated=False)
        self.assertEqual(code, 200)
        self.assertFalse(result["configured"])
        self.assertIsNone(result["client_id"])
        with patch.object(server, "ADSENSE_CLIENT_ID", "ca-pub-1234567890"), patch.object(
            server, "ADSENSE_SLOT_ID", "123456789"
        ):
            code, result, _ = self.call("/api/ads/config", authenticated=False)
        self.assertEqual(code, 200)
        self.assertTrue(result["configured"])
        self.assertEqual(result["provider"], "adsense")
        with patch.object(server, "ADSENSE_CLIENT_ID", "not-a-publisher-id"), patch.object(
            server, "ADSENSE_SLOT_ID", "123456789"
        ):
            code, result, _ = self.call("/api/ads/config", authenticated=False)
        self.assertEqual(code, 200)
        self.assertFalse(result["configured"])

    def test_mock_checkout_persists_ad_free_without_claiming_payment(self):
        self.sign_in()
        with patch.object(server, "BILLING_MODE", "mock"):
            code, result, _ = self.call("/api/billing/checkout", "POST", {})
        self.assertEqual(code, 200)
        self.assertIn("No payment was processed", result["message"])
        self.assertTrue(self.call("/api/plan")[1]["ad_free"])
        self.assertEqual(result["price_cents"], 100)

    def test_wireguard_dump_uses_rx_and_tx_counter_columns(self):
        key = "C" * 43 + "="
        output = "private-key\t51820\toff\n" + (
            f"{key}\t(preshared-key)\t(none)\t10.77.0.2/32\t0\t1234\t5678\toff\n"
        )
        self.assertEqual(
            parse_dump(output),
            [{"public_key": key, "rx_bytes": 1234, "tx_bytes": 5678}],
        )

    def test_signup_verifies_email_and_emails_server_number(self):
        code, result, _ = self.call(
            "/api/signup",
            "POST",
            {"email": "owner@example.com", "password": "a-long-secure-password"},
        )
        self.assertEqual(code, 202)
        self.assertIn("verify", result["message"].lower())
        self.assertEqual(server.send_smtp_email.call_count, 1)
        with server.connect_db() as db:
            account = db.execute(
                "SELECT id, server_number, verification_token, verified FROM accounts WHERE email = ?",
                ("owner@example.com",),
            ).fetchone()
        self.assertFalse(bool(account["verified"]))
        self.assertRegex(account["server_number"], r"^NN-\d{8}$")
        code, result, _ = self.call(
            "/api/verify",
            "POST",
            {"token": account["verification_token"]},
        )
        self.assertEqual(code, 200)
        self.assertTrue(result["verified"])
        self.assertEqual(server.send_smtp_email.call_count, 2)
        code, result, _ = self.call(
            "/api/login",
            "POST",
            {"email": "owner@example.com", "password": "a-long-secure-password"},
        )
        self.assertEqual(code, 200)
        code, result, _ = self.call("/api/account")
        self.assertEqual(code, 200)
        self.assertEqual(result["server_number"], account["server_number"])

    def test_signup_rejects_invalid_email_and_short_password(self):
        code, _, _ = self.call(
            "/api/signup",
            "POST",
            {"email": "not-an-email", "password": "a-long-secure-password"},
        )
        self.assertEqual(code, 400)
        code, _, _ = self.call(
            "/api/signup",
            "POST",
            {"email": "owner2@example.com", "password": "short"},
        )
        self.assertEqual(code, 400)

    def test_account_sessions_isolate_devices_and_wrong_email_cannot_use_admin_password(self):
        created = []
        for email in ("one@example.com", "two@example.com"):
            code, _, _ = self.call(
                "/api/signup",
                "POST",
                {"email": email, "password": "another-long-password"},
            )
            self.assertEqual(code, 202)
            with server.connect_db() as db:
                token = db.execute(
                    "SELECT verification_token FROM accounts WHERE email = ?",
                    (email,),
                ).fetchone()["verification_token"]
            self.assertEqual(self.call("/api/verify", "POST", {"token": token})[0], 200)
            created.append(email)

        def client_for(email):
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
            request = urllib.request.Request(
                self.base + "/api/login",
                data=json.dumps({"email": email, "password": "another-long-password"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            self.assertEqual(opener.open(request).status, 200)
            return opener

        one = client_for(created[0])
        two = client_for(created[1])

        def add_device(opener, name):
            request = urllib.request.Request(
                self.base + "/api/devices",
                data=json.dumps({"name": name, "category": "Phone"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            return json.loads(opener.open(request).read())

        one_device = add_device(one, "Private phone one")
        two_device = add_device(two, "Private phone two")
        for opener, expected, forbidden in (
            (one, "Private phone one", "Private phone two"),
            (two, "Private phone two", "Private phone one"),
        ):
            request = urllib.request.Request(self.base + "/api/devices")
            names = [item["name"] for item in json.loads(opener.open(request).read())["devices"]]
            self.assertIn(expected, names)
            self.assertNotIn(forbidden, names)

        attack = urllib.request.Request(
            self.base + f"/api/devices/{two_device['id']}",
            data=json.dumps({"name": "stolen", "category": "Phone"}).encode(),
            headers={"Content-Type": "application/json"},
            method="PATCH",
        )
        try:
            one.open(attack)
            self.fail("Cross-account device update unexpectedly succeeded")
        except urllib.error.HTTPError as error:
            self.assertEqual(error.code, 404)

        attack_usage = urllib.request.Request(
            self.base + "/api/usage",
            data=json.dumps(
                {
                    "device_id": two_device["id"],
                    "day": dt.date.today().isoformat(),
                    "download_bytes": 1,
                    "upload_bytes": 1,
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            one.open(attack_usage)
            self.fail("Cross-account usage write unexpectedly succeeded")
        except urllib.error.HTTPError as error:
            self.assertEqual(error.code, 404)

        with patch.object(server, "BILLING_MODE", "mock"):
            request = urllib.request.Request(
                self.base + "/api/billing/checkout",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            one.open(request)
        for opener, expected_ad_free in ((one, True), (two, False)):
            plan = json.loads(opener.open(self.base + "/api/plan").read())
            self.assertEqual(plan["ad_free"], expected_ad_free)

        code, _, _ = self.call(
            "/api/login",
            "POST",
            {"email": created[0], "password": "a-test-password-long-enough"},
        )
        self.assertEqual(code, 401)


if __name__ == "__main__":
    unittest.main()
