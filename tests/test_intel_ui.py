"""Exercise the Infrastructure intel page with a patched collector; no network access."""

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    from PySide6.QtCore import QCoreApplication, QEvent
    from PySide6.QtWidgets import QApplication
    from networkluki_cyberlab import intel, ui
    from networkluki_cyberlab.storage import Store


def fake_collection(seed, options, cancel=None, addresses=("192.0.2.10",)):
    edges = [{"source": ["domain", seed], "relation": "resolves_to", "target": ["ip", a], "provenance": "dns"}
             for a in addresses]
    edges.append({"source": ["domain", "shared.example"], "relation": "resolves_to", "target": ["ip", addresses[0]],
                  "provenance": "dns"})
    return {"module": "intel", "seed": {"kind": "domain", "value": seed}, "started_at": "", "finished_at": "",
            "sources": sorted(options["sources"]), "resolver": options["resolver"],
            "observations": [{"kind": "domain", "value": seed, "provenance": "dns",
                              "payload": {"records": {"A": list(addresses)}}}],
            "edges": edges, "coverage": [{"kind": "domain", "value": seed, "provenance": "dns", "direction": "out"}],
            "errors": [], "stats": {"edges": len(edges)}, "limitations": []}


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class IntelUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "data")
        self.window = ui.MainWindow(self.store)
        self.window.show()
        self.window.navigation.setCurrentRow(ui.INTEL_PAGE)
        self.app.processEvents()

    def tearDown(self):
        if self.window.worker is not None:
            self.window.cancel_job()
            self.wait_idle()
        self.window.close()
        self.window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.temp.cleanup()

    def wait_idle(self):
        deadline = time.monotonic() + 5
        while self.window.worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.assertIsNone(self.window.worker)

    def collect(self, seed="example.com", **kwargs):
        self.window.intel_seed.setText(seed)
        with patch.object(intel, "collect", side_effect=lambda s, o, cancel=None: fake_collection(s, o, cancel, **kwargs)):
            self.window.start_intel_collection()
            self.wait_idle()

    def test_page_is_appended(self):
        self.assertEqual(ui.PAGE_NAMES[ui.INTEL_PAGE], "Infrastructure intel")
        self.assertEqual(self.window.pages.currentIndex(), ui.INTEL_PAGE)
        self.assertEqual(self.window.intel_tabs.count(), 3)
        self.assertFalse(self.window.intel_sources["tls"].isChecked())
        self.assertTrue(self.window.intel_sources["dnssec"].isChecked())

    def test_invalid_seed_or_no_sources_does_not_start(self):
        with patch.object(ui, "show_message") as message:
            self.window.intel_seed.setText("10.0.0.1")
            self.window.start_intel_collection()
            self.window.intel_seed.setText("example.com")
            for box in self.window.intel_sources.values():
                box.setChecked(False)
            self.window.start_intel_collection()
        self.assertIsNone(self.window.worker)
        self.assertEqual(message.call_count, 2)

    def test_collection_builds_graph_history_and_pivots(self):
        self.collect()
        self.assertEqual(len(self.window.intel_view.nodes), 3)
        self.assertIn("shared IP address", self.window.intel_pivots.toPlainText())
        record = self.window.last_records["intel"]
        self.assertNotIn("observations", record["result"])
        self.assertEqual(record["result"]["graph_update"]["edges_new"], 2)
        self.collect(addresses=("192.0.2.20",))
        self.assertGreaterEqual(self.window.intel_changes_table.rowCount(), 2)
        texts = {self.window.intel_changes_table.item(r, 3).text() for r in range(self.window.intel_changes_table.rowCount())}
        self.assertIn("relation ended", texts)
        node = next(iter(self.window.intel_view.nodes.values()))
        node.setSelected(True)
        self.assertIn("RELATIONS", self.window.intel_details.toPlainText())

    def test_focus_search_and_ai_handoff_do_not_send(self):
        self.collect()
        self.window.intel_search.setText("shared.example")
        self.window.focus_intel_search()
        focus = self.window.intel_graph_data["focus"]
        self.assertEqual(next(n["value"] for n in self.window.intel_graph_data["nodes"] if n["id"] == focus), "shared.example")
        self.window.ai_consent.setChecked(True)
        with patch.object(self.window, "_start") as start:
            self.window.prepare_intel_ai()
        start.assert_not_called()
        self.assertFalse(self.window.ai_consent.isChecked())
        self.assertEqual(self.window.ai_question.toPlainText(), intel.RELATIONSHIP_QUESTION)
        self.assertIn("SHARED INFRASTRUCTURE", self.window.ai_evidence.toPlainText())

    def test_watchlist_auto_collection_advances_schedule(self):
        self.window.intel_seed.setText("example.com")
        self.window.add_intel_watch()
        self.assertEqual(self.window.intel_watch_table.rowCount(), 1)
        self.window._intel_tick()
        self.assertIsNone(self.window.worker)  # automatic collection is off by default
        self.window.intel_auto.setChecked(True)
        with patch.object(intel, "collect", side_effect=lambda s, o, cancel=None: fake_collection(s, o, cancel)):
            self.window._intel_tick()
            self.wait_idle()
        watch = self.store.list_intel_watches("Local lab")[0]
        self.assertIsNotNone(watch["last_run_at"])
        self.assertEqual(self.window.last_records["intel"]["result"]["watchlist_item"], watch["id"])
        with patch.object(intel, "collect") as collect:
            self.window._intel_tick()
        collect.assert_not_called()

    def test_export_view_and_project_in_both_formats(self):
        self.collect()
        node = next(iter(self.window.intel_view.nodes.values()))
        node.setPos(123.0, -45.0)
        target = Path(self.temp.name) / "export"
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(target) + ".json", "JSON (*.json)")):
            self.window.export_intel_graph()
        document = json.loads((Path(str(target) + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(document["scope"], "view")
        moved = next(n for n in document["nodes"] if n["id"] == node.node["id"])
        self.assertEqual((moved["x"], moved["y"]), (123.0, -45.0))
        self.window.intel_export_scope.setCurrentIndex(1)
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(target), "GraphML (*.graphml)")):
            self.window.export_intel_graph()
        text = (Path(str(target) + ".graphml")).read_text(encoding="utf-8")
        self.assertIn('edgedefault="directed"', text)
        self.assertIn("shared.example", text)
        self.assertIn("Exported · entities: 3", self.window.status.text())

    def test_export_requires_a_graph_and_confirms_appended_suffix_overwrite(self):
        with patch.object(ui, "show_message") as message, patch.object(ui.QFileDialog, "getSaveFileName") as dialog:
            self.window.export_intel_graph()
        dialog.assert_not_called()
        self.assertEqual(message.call_args.args[1], "Nothing to export")
        self.collect()
        existing = Path(self.temp.name) / "graph.graphml"
        existing.write_text("keep", encoding="utf-8")
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(existing)[:-8], "GraphML (*.graphml)")), \
                patch.object(ui.QMessageBox, "question", return_value=ui.QMessageBox.StandardButton.No):
            self.window.export_intel_graph()
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")

    def test_bogus_dnssec_is_flagged_in_summary_and_details(self):
        def bogus(seed, options, cancel=None):
            collection = fake_collection(seed, options, cancel)
            collection["observations"][0]["payload"]["dnssec"] = {
                "status": "bogus", "zone": seed, "reason": "DS RRset not validated",
                "rrsets": {"A": {"status": "bogus", "reason": "signature expired"}}}
            collection["dnssec"] = {"domain": seed, "status": "bogus"}
            return collection
        self.window.intel_seed.setText("example.com")
        with patch.object(intel, "collect", side_effect=bogus):
            self.window.start_intel_collection()
            self.wait_idle()
        self.assertIn("DNSSEC BOGUS for example.com", self.window.result_summaries["intel"].text())
        self.assertEqual(self.window.last_records["intel"]["result"]["dnssec"]["status"], "bogus")
        node = next(n for n in self.window.intel_view.nodes.values() if n.node["value"] == "example.com")
        node.setSelected(True)
        details = self.window.intel_details.toPlainText()
        self.assertIn("DNSSEC BOGUS · zone example.com · DS RRset not validated", details)
        self.assertIn("! A: signature expired", details)

    def test_project_switch_clears_graph(self):
        self.collect()
        self.window.project.setText("Other case")
        self.window.refresh_intel()
        self.assertEqual(self.window.intel_view.nodes, {})
        self.assertEqual(self.window.intel_seed.text(), "")


if __name__ == "__main__":
    unittest.main()
