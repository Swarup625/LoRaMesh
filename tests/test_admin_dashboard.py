"""Stage 3 tests: Admin Dashboard 6-section layout integration and preserved controls."""

from collections import Counter
from html.parser import HTMLParser
import os
import re
import shutil
import subprocess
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

    def test_dynamic_node_management_ui_controls_helpers_and_protections(self):
        c = self._logged_in_admin()
        rendered = c.get("/admin").get_data(as_text=True)

        # 1. Clean modal structure: single #nodeModal, single heading, exact 7 columns
        self.assertEqual(rendered.count('id="nodeModal"'), 1)
        modal_html = rendered.split('id="nodeModal"')[1].split("<!-- Edit User Modal -->")[0]
        self.assertEqual(modal_html.count("<h2>"), 1)
        self.assertIn("<h2>Manage Raspberry Pi Nodes</h2>", modal_html)
        headers = re.findall(r"<th[^>]*>([^<]+)</th>", modal_html)
        self.assertEqual(
            headers,
            ["ID", "Role", "Label", "Host / IP", "Port", "DL Loss", "D2D Loss", "Enabled", "Action"],
        )

        # 2. Add/Remove Relay & Receiver UI controls in Node Management & modal
        for needle in (
            'id="addRelayBtn"',
            'id="addReceiverBtn"',
            'id="modalAddRelayBtn"',
            'id="modalAddReceiverBtn"',
            'id="nodeEditorError"',
            "openNodeEditor('relay')",
            "openNodeEditor('receiver')",
            "addNodeEditorRow('relay')",
            "addNodeEditorRow('receiver')",
            "function removeNodeEditorRow(idx)",
        ):
            self.assertIn(needle, rendered)

        # 3. Zero duplicate JS function or top-level variable declarations
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", rendered, re.S)
        self.assertGreaterEqual(len(scripts), 1)
        combined_js = "\n".join(scripts)
        func_counts = Counter(re.findall(r"(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(", combined_js))
        dup_funcs = {k: v for k, v in func_counts.items() if v > 1}
        self.assertEqual(dup_funcs, {}, f"Duplicate JS function declarations: {dup_funcs}")

        top_var_counts = Counter(re.findall(r"^    (?:let|const|var)\s+([A-Za-z0-9_$]+)\b", combined_js, re.M))
        dup_vars = {k: v for k, v in top_var_counts.items() if v > 1}
        self.assertEqual(dup_vars, {}, f"Duplicate top-level JS variable declarations: {dup_vars}")

        # 4. Dynamic ID & port suggestion helpers + arbitrary relay IDs (no hardcoded relay ID 0)
        for needle in (
            "function nextAvailableNodeId(nodes)",
            "function nextAvailablePort(nodes)",
            "function syncEditorNodesFromDom()",
            "function renderNodeEditorRows()",
            "function showNodeEditorError(msg)",
        ):
            self.assertIn(needle, combined_js)
        self.assertEqual(combined_js.count("let selectedHelpers = new Set();"), 1)
        self.assertIn("let knownRelayIds = new Set();", combined_js)
        self.assertNotIn("new Set([0])", combined_js)

        # 5. Receiver enabled checkboxes are editable with last-enabled-receiver protection
        render_fn = combined_js.split("function renderNodeEditorRows()")[1].split("function openNodeEditor(")[0]
        self.assertIn('class="ed-enabled"', render_fn)
        self.assertIn("onNodeEditorEnabledChange(${idx}, this)", render_fn)
        self.assertNotIn("n.role === 'receiver' ? 'disabled'", render_fn)

        for needle in (
            "function onNodeEditorEnabledChange(idx, checkbox)",
            "Cannot remove the last enabled receiver node.",
            "At least one enabled receiver node is required.",
            "window.confirm(",
        ):
            self.assertIn(needle, combined_js)

        # 6. saveNodeEditor validates all fields, sends exactly one PUT /api/nodes, handles errors cleanly
        save_fn = combined_js.split("async function saveNodeEditor()")[1].split("// User Management")[0]
        put_calls = re.findall(r"fetch\(['\"]/api/nodes['\"],\s*\{\s*method:\s*['\"]PUT['\"]", save_fn, re.S)
        self.assertEqual(len(put_calls), 1, f"Expected exactly 1 PUT /api/nodes in saveNodeEditor, got {len(put_calls)}")
        for check in (
            "syncEditorNodesFromDom()",
            "n.role !== 'relay' && n.role !== 'receiver'",
            "n.port < 1024 || n.port > 65535",
            "seenEndpoints.has(ep)",
            "enabledRx < 1",
            "enabledTotal > 256",
            "if (!res.ok)",
            "closeNodeEditor()",
            "await fetchNodes()",
        ):
            self.assertIn(check, save_fn)
        # Ensure error branch returns before closing modal / refreshing nodes
        self.assertLess(save_fn.index("if (!res.ok)"), save_fn.index("closeNodeEditor()"))
        self.assertLess(save_fn.index("closeNodeEditor()"), save_fn.index("await fetchNodes()"))

        # 7. Demo Mode compatibility preserved
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        r_login = c_demo.post("/demo/login/admin", data={"csrf_token": tok})
        self.assertEqual(r_login.status_code, 302)
        demo_html = c_demo.get("/admin").get_data(as_text=True)
        self.assertIn('id="demoSessionBanner"', demo_html)
        self.assertIn('id="exitDemoBtn"', demo_html)
        self.assertIn('id="addRelayBtn"', demo_html)
        self.assertIn('id="addReceiverBtn"', demo_html)
        self.assertEqual(demo_html.count('id="nodeModal"'), 1)

        # 8. Embedded JS passes node --check syntax validation
        node_bin = shutil.which("node")
        if node_bin:
            for idx, script_src in enumerate(scripts):
                js_path = os.path.join(self.tmpdir.name, f"admin_script_{idx}.js")
                with open(js_path, "w", encoding="utf-8") as fh:
                    fh.write(script_src)
                proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"node --check failed on script block {idx}: {proc.stderr}",
                )

    def test_n_node_simulation_ui_controls_pipeline_telemetry_and_demo_mode(self):
        c = self._logged_in_admin()
        rendered = c.get("/admin").get_data(as_text=True)

        # 1. Local Simulation vs E22 Hardware mode indicator & error display
        for needle in (
            'id="simModeStrip"',
            'id="simModeBadge"',
            'id="simModeDetail"',
            'id="simControlError"',
            "LOCAL SIMULATION (SimRadio UDP)",
            "E22 HARDWARE (Raspberry Pi UART)",
            "function showSimControlError(msg)",
            "Simulation control failed",
        ):
            self.assertIn(needle, rendered)

        # 2. Per-node drop_dl / drop_d2d inputs & validation in node modal
        for needle in (
            'class="ed-drop-dl"',
            'class="ed-drop-d2d"',
            "DL loss must be between 0.0 and 1.0.",
            "D2D loss must be between 0.0 and 1.0.",
        ):
            self.assertIn(needle, rendered)

        # 3. Node card health, sim_pid_alive, loss, and available telemetry hooks
        for needle in (
            "node.sim_pid_alive",
            "DL Loss ${dropDlPct}%",
            "D2D Loss ${dropD2dPct}%",
            "tel.d2d_sent",
            "tel.d2d_heard",
            "tel.acks_sent",
            "tel.sha_prefix_ok",
            "8B SHA-256 OK",
            "8B SHA-256 FAILED",
        ):
            self.assertIn(needle, rendered)

        # 4. Dynamic Source -> N Relays -> Receiver pipeline & accurate 8-byte SHA-256 prefix wording
        for needle in (
            'id="broadcastPipeline"',
            "function renderBroadcastPipeline()",
            "8-byte SHA-256 prefix verified",
            "pipe-arrow",
        ):
            self.assertIn(needle, rendered)

        # 5. Log tabs include node status indicator dots
        self.assertIn("tab-dot", rendered)

        # 6. Demo Admin compatibility preserved
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        self.assertEqual(c_demo.post("/demo/login/admin", data={"csrf_token": tok}).status_code, 302)
        demo_html = c_demo.get("/admin").get_data(as_text=True)
        for needle in (
            'id="demoSessionBanner"',
            'id="exitDemoBtn"',
            'id="simModeStrip"',
            'id="simControlError"',
            'id="broadcastPipeline"',
        ):
            self.assertIn(needle, demo_html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
