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


if __name__ == "__main__":
    unittest.main(verbosity=2)
