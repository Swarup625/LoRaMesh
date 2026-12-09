"""Tests for public read-only Guest Demo Mode (/guest) and RBAC isolation."""

from collections import Counter
from html.parser import HTMLParser
import io
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402


def _assert_html_integrity(testcase, rendered):
    void_tags = {
        "area", "base", "br", "col", "embed", "hr", "img",
        "input", "link", "meta", "param", "source", "track", "wbr",
    }

    class IntegrityParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = []
            self.stack = []
            self.errors = []

        def handle_startendtag(self, tag, attrs):
            ln = self.getpos()[0]
            for k, v in attrs:
                if k == "id":
                    self.ids.append((v, ln))

        def handle_starttag(self, tag, attrs):
            ln = self.getpos()[0]
            for k, v in attrs:
                if k == "id":
                    self.ids.append((v, ln))
            if tag not in void_tags:
                self.stack.append((tag, ln))

        def handle_endtag(self, tag):
            if tag in void_tags:
                return
            ln = self.getpos()[0]
            if not self.stack:
                self.errors.append(f"Unexpected </{tag}> at line {ln}")
                return
            top_tag, top_ln = self.stack[-1]
            if top_tag == tag:
                self.stack.pop()
            else:
                self.errors.append(
                    f"Mismatched </{tag}> at line {ln}, expected </{top_tag}> (line {top_ln})"
                )

    parser = IntegrityParser()
    parser.feed(rendered)
    counts = Counter(i for i, _ in parser.ids)
    testcase.assertEqual({k: v for k, v in counts.items() if v > 1}, {})
    testcase.assertEqual(parser.errors, [])
    testcase.assertEqual(parser.stack, [])
    js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", rendered))
    testcase.assertEqual(sorted(js_ids - set(counts.keys())), [])
    return js_ids


class GuestDemoModeTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "guest_test.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True

    def tearDown(self):
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def test_login_page_offers_explore_as_guest_link(self):
        c = self.flask_app.test_client()
        r = c.get("/login")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('href="/guest"', html)
        self.assertIn("Explore as Guest", html)

    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_guest_dashboard_is_read_only_static_and_touches_no_agents_or_subprocesses(
        self, mock_get, mock_post, mock_popen
    ):
        c = self.flask_app.test_client()
        r = c.get("/guest")
        self.assertEqual(r.status_code, 200)
        rendered = r.get_data(as_text=True)

        # Must never talk to Pi agents or spawn protocol scripts
        mock_get.assert_not_called()
        mock_post.assert_not_called()
        mock_popen.assert_not_called()

        # Required demo labels, architecture, config, telemetry & login link
        for needle in (
            "DEMO MODE &mdash; SIMULATED DATA",
            "Source &rarr; Relay Nodes &rarr; Receiver",
            "1. Source (TX Gateway)",
            "2. Relay Nodes (D2D Helpers)",
            "3. Receiver (Target Node)",
            "8-byte SHA-256 prefix check",
            "Sample LoRa Fleet Status",
            "Sample LoRa &amp; D2D Configuration",
            "Sample Transfer Progress &amp; Logs",
            'href="/login"',
            "Back to Login",
        ):
            self.assertIn(needle, rendered)

        # Must contain zero upload inputs, forms, or protected API URLs
        for forbidden in (
            'type="file"',
            "<form",
            "/api/admin/users",
            "/api/nodes",
            "/api/sim/start",
            "/api/broadcast",
            "/api/source/broadcast",
            "/api/download",
        ):
            self.assertNotIn(forbidden, rendered, f"Unexpected token in guest_dashboard.html: {forbidden}")

        # HTML integrity: unique IDs, balanced tags, valid JS getElementById targets
        void_tags = {
            "area", "base", "br", "col", "embed", "hr", "img",
            "input", "link", "meta", "param", "source", "track", "wbr",
        }

        class IntegrityParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.ids = []
                self.stack = []
                self.errors = []

            def handle_startendtag(self, tag, attrs):
                ln = self.getpos()[0]
                for k, v in attrs:
                    if k == "id":
                        self.ids.append((v, ln))

            def handle_starttag(self, tag, attrs):
                ln = self.getpos()[0]
                for k, v in attrs:
                    if k == "id":
                        self.ids.append((v, ln))
                if tag not in void_tags:
                    self.stack.append((tag, ln))

            def handle_endtag(self, tag):
                if tag in void_tags:
                    return
                ln = self.getpos()[0]
                if not self.stack:
                    self.errors.append(f"Unexpected </{tag}> at line {ln}")
                    return
                top_tag, top_ln = self.stack[-1]
                if top_tag == tag:
                    self.stack.pop()
                else:
                    self.errors.append(
                        f"Mismatched </{tag}> at line {ln}, expected </{top_tag}> (line {top_ln})"
                    )

        parser = IntegrityParser()
        parser.feed(rendered)
        counts = Counter(i for i, _ in parser.ids)
        self.assertEqual({k: v for k, v in counts.items() if v > 1}, {})
        self.assertEqual(parser.errors, [])
        self.assertEqual(parser.stack, [])

        js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", rendered))
        self.assertGreater(len(js_ids), 3)
        self.assertEqual(sorted(js_ids - set(counts.keys())), [])

    def test_guest_is_blocked_from_all_portals_apis_and_mutations(self):
        c = self.flask_app.test_client()
        self.assertEqual(c.get("/guest").status_code, 200)

        # /guest is strictly read-only
        tok = c.get("/api/csrf-token").json["csrf_token"]
        self.assertEqual(c.post("/guest", headers={"X-CSRFToken": tok}).status_code, 405)

        # Guest cannot access any role portal
        for portal in ("/admin", "/source", "/receiver"):
            r = c.get(portal)
            self.assertEqual(r.status_code, 302, portal)
            self.assertIn("/login", r.headers["Location"])

        # Guest cannot read any protected API
        for path in (
            "/api/me",
            "/api/nodes",
            "/api/logs",
            "/api/download",
            "/api/admin/users",
            "/api/source/receivers",
            "/api/source/status",
        ):
            self.assertEqual(c.get(path).status_code, 401, path)

        # Guest cannot perform uploads, user creation, config edits, sim control, or broadcasts
        blocked_writes = [
            ("post", "/api/admin/users", {"json": {"username": "hack", "role": "source", "password": "Password123"}}),
            ("post", "/api/nodes", {"json": {"driver": "e22"}}),
            ("put", "/api/nodes", {"json": {"driver": "e22"}}),
            ("post", "/api/sim/start", {}),
            ("post", "/api/sim/stop", {}),
            ("post", "/api/preview", {"json": {"duty_cycle": 10}}),
            ("post", "/api/broadcast", {"data": {"file": (io.BytesIO(b"x"), "a.bin")}}),
            ("post", "/api/stop", {}),
            ("post", "/api/source/broadcast", {"data": {"file": (io.BytesIO(b"x"), "a.bin"), "receiver_id": "2"}}),
            ("post", "/api/source/stop", {}),
        ]
        for method, path, kw in blocked_writes:
            r = getattr(c, method)(path, headers={"X-CSRFToken": tok}, **kw)
            self.assertEqual(r.status_code, 401, (method, path))

        # Guest also blocked from Receiver APIs
        for rx_path in ("/api/receiver/status", "/api/receiver/files", "/api/receiver/download"):
            self.assertEqual(c.get(rx_path).status_code, 401, rx_path)

    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_portal_selection_page_and_three_guest_previews(self, mock_get, mock_post, mock_popen):
        c = self.flask_app.test_client()

        # 1. Portal selection page at /
        r_root = c.get("/")
        self.assertEqual(r_root.status_code, 200)
        root_html = r_root.get_data(as_text=True)
        for needle in (
            "Admin Portal",
            "Source Portal",
            "Receiver Portal",
            "8-byte SHA-256 prefix check",
            'href="/login?next=/admin"',
            'href="/login?next=/source"',
            'href="/login?next=/receiver"',
            'href="/guest/admin"',
            'href="/guest/source"',
            'href="/guest/receiver"',
            'href="/guest"',
        ):
            self.assertIn(needle, root_html)
        _assert_html_integrity(self, root_html)

        # 2. Three separate read-only guest previews
        preview_specs = [
            (
                "/guest/admin",
                [
                    "DEMO MODE &mdash; SIMULATED DATA",
                    "Overview",
                    "User Management",
                    "Node Management",
                    "LoRa Configuration",
                    "Broadcast Control",
                    "Logs",
                    "8-byte SHA-256 prefix check OK",
                    'href="/login?next=/admin"',
                ],
            ),
            (
                "/guest/source",
                [
                    "DEMO MODE &mdash; SIMULATED DATA",
                    "Target Receiver",
                    "firmware_v2.4.bin",
                    "Start Broadcast (Demo Disabled)",
                    "Transmission Progress &amp; Logs",
                    "8-byte SHA-256 prefix check",
                    'href="/login?next=/source"',
                ],
            ),
            (
                "/guest/receiver",
                [
                    "DEMO MODE &mdash; SIMULATED DATA",
                    "Reception Status &amp; Telemetry",
                    "Decoded Batches",
                    "8-byte SHA-256 prefix check OK",
                    "firmware_v2.4.bin",
                    "Download Verified File (Demo Disabled)",
                    "Simulated Receiver Logs",
                    'href="/login?next=/receiver"',
                ],
            ),
        ]

        tok = c.get("/api/csrf-token").json["csrf_token"]
        forbidden_tokens = (
            'type="file"',
            "<form",
            "/api/admin/users",
            "/api/nodes",
            "/api/sim/start",
            "/api/broadcast",
            "/api/source/broadcast",
            "/api/receiver/download",
            "/api/download",
        )
        for route, needles in preview_specs:
            resp = c.get(route)
            self.assertEqual(resp.status_code, 200, route)
            body = resp.get_data(as_text=True)
            for needle in needles:
                self.assertIn(needle, body, (route, needle))
            for bad in forbidden_tokens:
                self.assertNotIn(bad, body, (route, bad))
            _assert_html_integrity(self, body)
            # Strictly GET-only
            self.assertEqual(c.post(route, headers={"X-CSRFToken": tok}).status_code, 405, route)

        mock_get.assert_not_called()
        mock_post.assert_not_called()
        mock_popen.assert_not_called()

    def test_portal_login_redirect_preserves_intended_portal_and_blocks_open_redirects(self):
        auth.create_user("p_admin", "AdminPass123", "admin", self.db)
        auth.create_user("p_source", "SourcePass123", "source", self.db)
        auth.create_user("p_receiver", "ReceiverPass123", "receiver", self.db)

        for username, password, expected_home in (
            ("p_admin", "AdminPass123", "/admin"),
            ("p_source", "SourcePass123", "/source"),
            ("p_receiver", "ReceiverPass123", "/receiver"),
        ):
            c = self.flask_app.test_client()
            login_page = c.get(f"/login?next={expected_home}")
            self.assertEqual(login_page.status_code, 200)
            html = login_page.get_data(as_text=True)
            self.assertIn(f'name="next" value="{expected_home}"', html)
            m = re.search(r'name="csrf_token" value="([^"]+)"', html)
            self.assertIsNotNone(m)
            r = c.post(
                "/login",
                data={
                    "username": username,
                    "password": password,
                    "next": expected_home,
                    "csrf_token": m.group(1),
                },
            )
            self.assertEqual(r.status_code, 302)
            self.assertEqual(r.headers["Location"], expected_home)

        # External, malformed & cross-role redirect attempts must be rejected for all roles
        bad_targets = (
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/admin/../source",
            "/admin/%2e%2e/receiver",
            "/admin?next=/source",
        )
        cross_role_cases = (
            ("p_admin", "AdminPass123", "/admin", ("/source", "/receiver") + bad_targets),
            ("p_source", "SourcePass123", "/source", ("/admin", "/receiver") + bad_targets),
            ("p_receiver", "ReceiverPass123", "/receiver", ("/admin", "/source") + bad_targets),
        )
        for username, password, expected_home, rejected_list in cross_role_cases:
            for bad_next in rejected_list:
                c = self.flask_app.test_client()
                html = c.get("/login", query_string={"next": bad_next}).get_data(as_text=True)
                m = re.search(r'name="csrf_token" value="([^"]+)"', html)
                self.assertIsNotNone(m)
                r = c.post(
                    "/login",
                    data={
                        "username": username,
                        "password": password,
                        "next": bad_next,
                        "csrf_token": m.group(1),
                    },
                )
                self.assertEqual(r.status_code, 302, (username, bad_next))
                self.assertEqual(r.headers["Location"], expected_home, (username, bad_next))

    def test_html_integrity_checker_extracts_js_ids_and_detects_missing_id(self):
        # Verify real getElementById references are extracted from rendered guest pages
        c = self.flask_app.test_client()
        admin_html = c.get("/guest/admin").get_data(as_text=True)
        admin_js_ids = _assert_html_integrity(self, admin_html)
        self.assertIn("guestAdminTabs", admin_js_ids)

        guest_html = c.get("/guest").get_data(as_text=True)
        guest_js_ids = _assert_html_integrity(self, guest_html)
        self.assertGreater(len(guest_js_ids), 3)

        # Verify both single-quoted and double-quoted getElementById calls are extracted
        valid_sample = (
            '<div id="presentA"></div><div id="presentB"></div>'
            "<script>document.getElementById('presentA'); document.getElementById(\"presentB\");</script>"
        )
        self.assertEqual(_assert_html_integrity(self, valid_sample), {"presentA", "presentB"})

        # Verify a deliberately missing HTML ID is caught by the integrity checker
        broken_sample = (
            '<div id="presentA"></div>'
            "<script>document.getElementById('presentA'); document.getElementById('missingTarget');</script>"
        )
        with self.assertRaises(AssertionError) as ctx:
            _assert_html_integrity(self, broken_sample)
        self.assertIn("missingTarget", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
