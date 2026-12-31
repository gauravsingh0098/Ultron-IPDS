"""Static integration contracts between the PyQt host, SOC page and ULTRON workspace.

These checks deliberately use only the Python standard library so they can run in
the lightweight frontend validation job without installing the desktop stack.
"""
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "src" / "frontend"


class DashboardMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.script_sources = []
        self.stylesheets = []
        self.ids = set()
        self.id_counts = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"])
            self.id_counts[values["id"]] = self.id_counts.get(values["id"], 0) + 1
        if tag == "script" and values.get("src"):
            self.script_sources.append(values["src"])
        if tag == "link" and values.get("rel") == "stylesheet" and values.get("href"):
            self.stylesheets.append(values["href"])


class DashboardContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (FRONTEND / "dashboard.html").read_text(encoding="utf-8")
        cls.app = (ROOT / "app.py").read_text(encoding="utf-8")
        cls.command_center = (FRONTEND / "ultron_soc_command_center.js").read_text(
            encoding="utf-8"
        )
        cls.css = (FRONTEND / "ultron_soc_command_center.css").read_text(
            encoding="utf-8"
        )
        cls.legacy_soc = (FRONTEND / "sentinel_soc.js").read_text(encoding="utf-8")
        cls.markup = DashboardMarkup()
        cls.markup.feed(cls.html)

    def test_pyqt_host_loads_the_canonical_dashboard(self):
        self.assertIn('"src", "frontend", "dashboard.html"', self.app)
        self.assertTrue((FRONTEND / "dashboard.html").is_file())

    def test_command_centre_javascript_and_styles_are_referenced(self):
        self.assertIn("ultron_soc_command_center.js", self.markup.script_sources)
        self.assertIn("ultron_soc_command_center.css", self.markup.stylesheets)
        for source in self.markup.script_sources:
            self.assertTrue((FRONTEND / source).is_file(), source)
        for href in self.markup.stylesheets:
            if "://" not in href:
                self.assertTrue((FRONTEND / href).is_file(), href)

    def test_ultron_toggle_and_workspace_switch_are_present(self):
        self.assertIn("ultronToggle", self.markup.ids)
        self.assertIn("pageSwitch", self.markup.ids)
        self.assertIn('aria-pressed="false"', self.html)
        self.assertIn('id="page-ai"', self.html)
        self.assertIn('id="page-dashboard"', self.html)

    def test_every_command_centre_action_has_a_python_dispatch_handler(self):
        frontend_actions = set(
            re.findall(r'action\s*:\s*["\']([^"\']+)["\']', self.command_center)
        )
        backend_actions = set(
            re.findall(r'action\s*==\s*["\']([^"\']+)["\']', self.app)
        )
        self.assertGreaterEqual(len(frontend_actions), 25)
        self.assertFalse(
            frontend_actions - backend_actions,
            "Dashboard commands without backend handlers: "
            + ", ".join(sorted(frontend_actions - backend_actions)),
        )

    def test_motion_respects_reduced_motion_preference(self):
        self.assertIn("prefers-reduced-motion:reduce", self.css)

    def test_dashboard_does_not_claim_synthetic_live_events(self):
        self.assertIn("NO SYNTHETIC EVENTS", self.command_center)
        self.assertIn("LIVE BACKEND EVENTS", self.command_center)

    def test_dashboard_ids_are_unique(self):
        counts = dict(self.markup.id_counts)
        generated_ids = re.findall(r"\bid=['\"]([^'\"]+)['\"]", self.command_center)
        for element_id in generated_ids:
            counts[element_id] = counts.get(element_id, 0) + 1
        duplicates = sorted(
            element_id for element_id, count in counts.items() if count > 1
        )
        self.assertFalse(duplicates, "Duplicate dashboard IDs: " + ", ".join(duplicates))

    def test_dashboard_labels_match_the_underlying_telemetry(self):
        self.assertIn("Rotating GeoIP globe. Arcs appear when observed network flows", self.html)
        self.assertIn("Packets observed", self.html)
        self.assertIn("Packets by protocol", self.html)
        self.assertIn("Local sensor metrics", self.html)
        self.assertIn("No endpoint inventory is configured.", self.html)

    def test_ultron_workspace_keeps_existing_mode_and_task_controls_visible(self):
        self.assertIn('moveExistingNode("modes", modeSlot)', self.command_center)
        self.assertIn('moveExistingNode("cmdForm", commandSlot)', self.command_center)
        self.assertIn('moveExistingNode("cmdReply", commandSlot)', self.command_center)
        self.assertIn('id="soc-brain-controls"', self.command_center)
        self.assertIn('id="soc-side-controls"', self.command_center)

    def test_ultron_particle_logo_has_no_caption_or_brand_name_beneath_it(self):
        self.assertNotIn("soc-core-caption", self.command_center)
        self.assertIn('core.insertBefore(coreCanvas, core.firstChild)', self.command_center)
        self.assertIn('aria-label", "Animated ULTRON particle-sphere core"', self.command_center)

    def test_ultron_core_has_layered_animation_and_reduced_motion_support(self):
        self.assertIn("ultron-orbit-rotate", self.css)
        self.assertIn("ultron-core-float", self.css)
        self.assertIn("ultron-core-breathe-active", self.css)
        self.assertIn("@media(prefers-reduced-motion:reduce)", self.css)

    def test_soc_overview_uses_responsive_visual_refresh_without_changing_data_sources(self):
        self.assertIn("#page-dashboard .hero", self.css)
        self.assertIn("#page-dashboard .globe-wrap", self.css)
        self.assertIn("@media(max-width:700px)", self.css)
        self.assertIn('id="globe"', self.html)
        self.assertIn('id="geoMap"', self.html)

    def test_ultron_core_visual_state_uses_backend_enablement(self):
        self.assertIn('corePanel.classList.toggle("is-enabled", statusData.enabled === true)', self.command_center)
        self.assertIn("ultron-core-idle", self.css)
        self.assertIn(".soc-center.is-enabled .soc-core-canvas{animation-name:ultron-core-active", self.css)

    def test_packet_flow_uses_real_capture_metadata(self):
        self.assertIn('id="packetFlow"', self.html)
        self.assertIn("function packetFlow()", self.html)
        self.assertIn('"src_port": p.get("sport", 0)', self.app)
        self.assertIn('"dst_port": p.get("dport", 0)', self.app)
        self.assertIn('"bytes": p.get("size", 0)', self.app)
        self.assertIn("window.ingestFlows(flows)", self.app)
        self.assertIn("function ingestFlows(items)", self.html)
        self.assertIn("Packets observed per UI batch (~3 s)", self.html)
        self.assertIn("No simulated packets are shown.", self.html)

    def test_dashboard_has_operator_workflow_flowchart(self):
        self.assertIn('class="workflow-flow"', self.html)
        self.assertIn("APPROVED RESPONSE", self.html)
        self.assertIn("Policy and operator gate", self.html)

    def test_compact_dashboard_has_visible_live_charts_and_geoip_status(self):
        self.assertIn('id="bandwidth"', self.html)
        self.assertIn('id="hourly"', self.html)
        self.assertIn('id="geo-map-status"', self.html)
        self.assertIn('id="severityMix"', self.html)
        self.assertNotIn('<details class="visual-details"><summary>Open flow activity timeline', self.html)

    def test_synthetic_demo_and_prefilled_sample_events_are_removed(self):
        self.assertNotIn("socDemoThreat", self.legacy_soc)
        self.assertNotIn("setThreatDemoMode", self.legacy_soc)
        self.assertNotIn("soc-demo-toggle", self.legacy_soc)
        self.assertNotIn("sample-auth-1", self.command_center)


    def test_live_geoip_map_uses_verified_backend_locations(self):
        self.assertIn('id="geoMap"', self.html)
        self.assertIn("window.GeoMap", self.html)
        self.assertIn("S.geo.ip_table", self.html)
        self.assertIn("S.flows", self.html)
        self.assertIn("row.is_private!==true", self.html)
        self.assertIn("row.is_loopback!==true", self.html)
        self.assertIn("row.is_multicast!==true", self.html)
        self.assertIn("GeoMap.create($('geoMap'))", self.html)
        self.assertIn("GeoMap.statusText()", self.html)

    def test_capture_state_does_not_claim_live_before_capture(self):
        self.assertIn('id="capture-state-label">Waiting for capture', self.html)
        self.assertIn("Live telemetry appears after capture starts", self.html)
        self.assertNotIn('id="capture-state-label">Sensor ready', self.html)

    def test_network_chart_label_matches_the_actual_metric(self):
        self.assertIn("<h3>Packets per update</h3>", self.html)
        self.assertIn("Captured packets · ~3 sec batches", self.html)
        self.assertIn("does not expose Gbps throughput", self.html)


    def test_soc_does_not_create_synthetic_startup_activity_or_zero_metrics(self):
        self.assertNotIn('addLog("Sentinel UI online"', self.legacy_soc)
        self.assertIn('mirror("s-total-alerts","soc-total-alerts","—")', self.legacy_soc)
        self.assertIn('mirror("s-uptime","soc-uptime","—")', self.legacy_soc)


    def test_qt_bridge_delivers_ultron_commands_once_in_fifo_order(self):
        self.assertIn("window.__ultronTakePendingCommand", self.html)
        self.assertIn("queue.push(JSON.stringify(command))", self.html)
        self.assertIn("window.__ultronEnqueueCommand", self.html)
        self.assertIn("window.__ultronTakePendingCommand", self.app)
        self.assertNotIn('self._js("window._altron_pending_command=null;")', self.app)

    def test_response_approval_request_requires_reason_and_supported_duration(self):
        self.assertIn('form.dataset.socBlockForm', self.command_center)
        self.assertIn('reason.required = true', self.command_center)
        self.assertIn('reason.length < 5', self.command_center)
        self.assertIn('[300,600,900,1800,3600].includes(duration)', self.command_center)
        self.assertIn('duration_seconds:duration', self.command_center)
        self.assertIn('This creates an approval request only.', self.command_center)
        self.assertIn('!value("soc-learning-precision")', self.command_center)
        self.assertIn('!value("soc-learning-recall")', self.command_center)
        self.assertIn('!value("soc-learning-f1")', self.command_center)

    def test_approval_execution_is_disabled_when_ultron_is_off(self):
        self.assertIn('approve.disabled = !enabled', self.command_center)
        self.assertIn('Enable ULTRON before approving a response action.', self.command_center)

    def test_offline_evaluation_forms_do_not_preload_demo_values(self):
        self.assertNotIn('value="operator-fixture-set"', self.command_center)
        self.assertNotIn('value="100"', self.command_center)
        self.assertNotIn('value="0"', self.command_center)
        self.assertNotIn('[{"events":[],"expected_rules":[]}]', self.command_center)
        self.assertIn('Paste labelled scenarios from your offline evaluation dataset.', self.command_center)


    def test_advanced_workflows_are_individually_collapsible_and_navigable(self):
        self.assertIn('className = "soc-workflow-detail"', self.command_center)
        self.assertIn('group.append(heading, section)', self.command_center)
        self.assertIn('while (collapsedGroup)', self.command_center)
        self.assertIn('collapsedGroup.open = true', self.command_center)
        self.assertIn('.soc-workflow-detail>summary', self.css)


    def test_approval_queue_distinguishes_loading_from_empty(self):
        self.assertIn("approvalsLoaded:false", self.html)
        self.assertIn("S.approvalsLoaded=true", self.html)
        self.assertIn('state.approvalsLoaded !== true', self.command_center)
        self.assertIn("Waiting for the approval queue from the backend", self.command_center)

    def test_ultron_status_does_not_show_zero_counts_before_backend_snapshot(self):
        self.assertIn("const statusReceived = Object.keys(statusData).length > 0", self.command_center)
        self.assertIn('"SYSTEM · WAITING FOR BACKEND"', self.command_center)
        self.assertIn('statusReceived ? String(open) : "—"', self.command_center)


    def test_normal_soc_dashboard_loads_its_scoped_light_theme(self):
        self.assertIn('href="soc_dashboard_light.css"', self.markup.stylesheets)
        self.assertIn("--space-unit:8px", (FRONTEND / "soc_dashboard_light.css").read_text(encoding="utf-8"))
        self.assertIn("radial-gradient(ellipse at 88% 4%", (FRONTEND / "soc_dashboard_light.css").read_text(encoding="utf-8"))
        self.assertIn("backdrop-filter:blur(18px)", (FRONTEND / "soc_dashboard_light.css").read_text(encoding="utf-8"))
        self.assertIn('body[data-page="dashboard"]', (FRONTEND / "soc_dashboard_light.css").read_text(encoding="utf-8"))

    def test_normal_soc_dashboard_keeps_existing_live_panels_and_geoip_globe(self):
        self.assertIn('id="globe"', self.html)
        self.assertIn('id="kpis"', self.html)
        self.assertIn('id="feed"', self.html)
        self.assertIn('id="heat"', self.html)
        self.assertIn('id="incidents"', self.html)
        self.assertIn('id="bandwidth"', self.html)

    def test_incident_queue_supports_severity_filter_and_time_sort(self):
        self.assertIn('id="sevFilter"', self.html)
        self.assertIn('id="incident-sort"', self.html)
        self.assertIn("let incidentSort='newest'", self.html)
        self.assertIn("incidentSort==='newest'?bt-at:at-bt", self.html)
        self.assertIn("incidentSort=incidentSort==='newest'?'oldest':'newest'", self.html)

    def test_light_soc_theme_does_not_restyle_ultron_workspace(self):
        css = (FRONTEND / "soc_dashboard_light.css").read_text(encoding="utf-8")
        self.assertNotIn('body[data-page="ai"]', css)
        self.assertIn('body[data-page="dashboard"] .hero', css)
        self.assertIn("@media(prefers-reduced-motion:reduce)", css)


if __name__ == "__main__":
    unittest.main()
