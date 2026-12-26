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

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"])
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


if __name__ == "__main__":
    unittest.main()
