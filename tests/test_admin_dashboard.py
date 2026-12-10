"""Stage 3 tests: Admin Dashboard 6-section layout integration and preserved controls."""

from collections import Counter
from html.parser import HTMLParser
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class AdminDashboardIntegrationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage3_users.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True
        auth.create_user("admin_s3", "AdminSecret123", "admin", self.db)

    def tearDown(self):
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _logged_in_admin(self):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post(
            "/login",
            data={"username": "admin_s3", "password": "AdminSecret123", "csrf_token": tok},
        )
        self.assertEqual(r.status_code, 302)
        return c

    def test_six_organized_sections_and_nav_present(self):
        c = self._logged_in_admin()
        r = c.get("/admin")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)

        for section_key in ("overview", "users", "nodes", "config", "broadcast", "logs"):
            self.assertIn(f'data-section="{section_key}"', html)
            self.assertIn(f'id="panel-{section_key}"', html)

        for heading in (
            "System Overview",
            "User Management",
            "Node Management",
            "LoRa Configuration",
            "Broadcast Control",
            "Node &amp; Broadcast Logs",
        ):
            self.assertIn(heading, html)

    def test_all_existing_controls_and_security_hooks_preserved(self):
        c = self._logged_in_admin()
        html = c.get("/admin").get_data(as_text=True)

        required_ids = [
            "modeE22Btn",
            "modeSimBtn",
            "simClusterBtn",
            "nodesGrid",
            "nodeModal",
            "freqBand",
            "txPower",
            "airRate",
            "dutyCycle",
            "chunkSize",
            "protocolMode",
            "sfD2d",
            "dropDl",
            "previewBar",
            "dropzone",
            "fileInput",
            "startBtn",
            "stopBtn",
            "phasePill",
            "progressFill",
            "downloadBanner",
            "downloadLink",
            "logTabs",
            "logOutput",
            "userMgmtSection",
            "createUserForm",
            "usersTableBody",
            "userEditModal",
            "userPwModal",
        ]
        for dom_id in required_ids:
            self.assertIn(f'id="{dom_id}"', html, f"Missing element id={dom_id}")

        self.assertIn('name="csrf-token"', html)
        self.assertIn("X-CSRFToken", html)
        self.assertIn('action="/logout"', html)

    def test_html_has_unique_ids_balanced_tags_and_valid_js_targets(self):
        c = self._logged_in_admin()
        rendered = c.get("/admin").get_data(as_text=True)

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
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(duplicates, {}, f"Duplicate HTML IDs found: {duplicates}")
        self.assertEqual(parser.errors, [], f"HTML tag errors: {parser.errors}")
        self.assertEqual(parser.stack, [], f"Unclosed HTML tags: {parser.stack}")

        # Every static document.getElementById(...) in the script must match a unique DOM element
        js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", rendered))
        self.assertGreater(len(js_ids), 20)
        missing = sorted(js_ids - set(counts.keys()))
        self.assertEqual(missing, [], f"JS references missing HTML IDs: {missing}")

        # Verify key sections are cleanly separated (no misnested headings)
        users_panel = rendered.split('id="panel-users"')[1].split('id="panel-nodes"')[0]
        nodes_panel = rendered.split('id="panel-nodes"')[1].split('id="panel-config"')[0]
        self.assertNotIn("Radio &amp; Protocol Parameters", users_panel)
        self.assertIn('id="nodesGrid"', nodes_panel)
        self.assertIn('id="lastPollLabel"', nodes_panel)

    def test_vertical_sidebar_navigation_in_real_and_demo_admin_modes(self):
        # 1. Real Admin mode
        c_real = self._logged_in_admin()
        real_html = c_real.get("/admin").get_data(as_text=True)
        for needle in (
            'id="adminSidebar"',
            'id="sidebarCollapseBtn"',
            'id="mobileMenuBtn"',
            'id="mobileCloseBtn"',
            'id="sidebarBackdrop"',
            "LoRaMesh",
            "Admin Control",
            "Dashboard",
            "Management",
            "Radio &amp; Operations",
            "toggleSidebarCollapse()",
            "openMobileSidebar()",
            "closeMobileSidebar()",
        ):
            self.assertIn(needle, real_html)
        self.assertNotIn('id="demoSessionBanner"', real_html)

        # 2. Demo Admin mode (one-click demo login -> /admin)
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        r_login = c_demo.post("/demo/login/admin", data={"csrf_token": tok})
        self.assertEqual(r_login.status_code, 302)
        self.assertEqual(r_login.headers["Location"], "/admin")
        demo_html = c_demo.get("/admin").get_data(as_text=True)
        self.assertIn('id="demoSessionBanner"', demo_html)
        self.assertIn('id="exitDemoBtn"', demo_html)
        self.assertIn('id="adminSidebar"', demo_html)
        for section_key in ("overview", "users", "nodes", "config", "broadcast", "logs"):
            self.assertIn(f'data-section="{section_key}"', demo_html)
            self.assertIn(f'id="panel-{section_key}"', demo_html)

    def test_sidebar_structure_exact_six_nav_buttons_no_duplicates_and_responsive_hooks(self):
        c = self._logged_in_admin()
        rendered = c.get("/admin").get_data(as_text=True)

        # Exactly six navigation buttons, all inside #adminSidebar (no old horizontal nav)
        nav_sections = re.findall(r'class="[^"]*\bnav-tab\b[^"]*"[^>]*data-section="([^"]+)"', rendered)
        self.assertEqual(nav_sections, ["overview", "users", "nodes", "config", "broadcast", "logs"])
        sidebar_block = rendered.split('id="adminSidebar"')[1].split("</aside>")[0]
        sidebar_nav_sections = re.findall(r'data-section="([^"]+)"', sidebar_block)
        self.assertEqual(sidebar_nav_sections, ["overview", "users", "nodes", "config", "broadcast", "logs"])

        # admin-shell contains sidebarBackdrop, adminSidebar, and admin-main as siblings in order
        shell_idx = rendered.index('class="admin-shell"')
        backdrop_idx = rendered.index('id="sidebarBackdrop"')
        sidebar_idx = rendered.index('id="adminSidebar"')
        main_idx = rendered.index('class="admin-main"')
        self.assertTrue(shell_idx < backdrop_idx < sidebar_idx < main_idx)

        # No duplicate simClusterBtn or logout controls
        self.assertEqual(rendered.count('id="simClusterBtn"'), 1)
        self.assertEqual(rendered.count('action="/logout"'), 1)

        # Panel switching & responsive/collapse persistence hooks present
        for hook in (
            "function switchSection(section)",
            "VALID_SECTIONS = ['overview', 'users', 'nodes', 'config', 'broadcast', 'logs']",
            "localStorage.setItem('loramesh_sidebar_collapsed'",
            "localStorage.getItem('loramesh_sidebar_collapsed')",
            "sb.classList.toggle('collapsed')",
            "sb.classList.add('mobile-open')",
            "sb.classList.remove('mobile-open')",
            "@media (max-width: 960px)",
        ):
            self.assertIn(hook, rendered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
