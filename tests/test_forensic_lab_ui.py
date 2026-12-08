"""Exercise the Forensics lab page: examiner gate, custody entries, verification, report and AI handoff."""

import hashlib
import importlib.util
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
    from networkluki_cyberlab import ui
    from networkluki_cyberlab.forensic_lab import HYPOTHESIS_QUESTION
    from networkluki_cyberlab.storage import Store


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class ForensicLabUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "data")
        self.window = ui.MainWindow(self.store)
        self.window.show()
        self.app.processEvents()
        self.evidence = self.root / "evidence.bin"
        self.content = b"case evidence"
        self.evidence.write_bytes(self.content)
        self.window.lab_evidence_path.setText(str(self.evidence))

    def tearDown(self):
        if self.window.worker is not None:
            self.window.cancel_job()
            self.wait_idle()
        self.window.close()
        self.window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.window = None
        self.temp.cleanup()

    def wait_idle(self):
        deadline = time.monotonic() + 5
        while self.window.worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.assertIsNone(self.window.worker, "Worker did not finish")

    def test_lab_page_is_appended_and_reachable(self):
        self.assertEqual(ui.PAGE_NAMES[ui.LAB_PAGE], "Forensics lab")
        self.window.navigation.setCurrentRow(ui.LAB_PAGE)
        self.assertEqual(self.window.pages.currentIndex(), ui.LAB_PAGE)
        self.assertEqual(self.window.lab_tabs.count(), 6)

    def test_examiner_is_required_before_any_lab_job(self):
        with patch.object(ui, "show_message") as message:
            self.window.start_evidence_acquisition()
        self.assertIsNone(self.window.worker)
        self.assertIn("Examiner", message.call_args.args[1])
        self.assertEqual(self.store.list_custody_events("Local lab"), [])

    def test_baseline_then_verification_records_custody(self):
        self.window.lab_examiner.setText("Analyst One")
        self.window.start_evidence_acquisition()
        self.wait_idle()
        digest = hashlib.sha256(self.content).hexdigest()
        self.assertEqual(self.window.lab_expected_hash.text(), digest)
        self.window.start_evidence_verification()
        self.wait_idle()
        events = self.store.list_custody_events("Local lab")
        self.assertEqual([event["action"] for event in events], ["acquired", "verified"])
        self.assertEqual({event["evidence_sha256"] for event in events}, {digest})
        self.assertEqual(events[0]["examiner"], "Analyst One")
        self.assertIn("Custody entry recorded", self.window.result_summaries["evidence"].text())
        self.assertEqual(self.window.custody_table.rowCount(), 2)
        self.assertTrue(self.store.verify_custody_chain("Local lab")["valid"])
        self.assertEqual(self.evidence.read_bytes(), self.content)

    def test_mismatch_warns_and_is_recorded(self):
        self.window.lab_examiner.setText("Analyst One")
        self.window.lab_expected_hash.setText("0" * 64)
        with patch.object(ui, "show_message") as message:
            self.window.start_evidence_verification()
            self.wait_idle()
        self.assertIn("HASH MISMATCH", self.window.result_summaries["evidence"].text())
        self.assertEqual(message.call_args.args[1], "Evidence hash mismatch")
        self.assertIn("MISMATCH", self.store.list_custody_events("Local lab")[0]["note"])

    def test_invalid_expected_hash_does_not_start(self):
        self.window.lab_examiner.setText("Analyst One")
        self.window.lab_expected_hash.setText("not-a-hash")
        with patch.object(ui, "show_message"):
            self.window.start_evidence_verification()
        self.assertIsNone(self.window.worker)

    def test_manual_entry_report_and_ai_handoff_do_not_send(self):
        self.window.lab_examiner.setText("Analyst One")
        self.window.custody_evidence.setText("Laptop image, bag 12")
        self.window.custody_action.setCurrentIndex(1)
        self.window.custody_note.setText("Transferred from field team to lab")
        self.window.add_custody_entry()
        event = self.store.list_custody_events("Local lab")[0]
        self.assertEqual((event["action"], event["examiner"]), ("transferred", "Analyst One"))
        destination = self.root / "report.md"
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(destination), "")):
            self.window.generate_case_report()
        report = destination.read_text(encoding="utf-8")
        self.assertIn("Laptop image, bag 12", report)
        self.assertIn(self.store.verify_custody_chain("Local lab")["head_hash"], report)
        self.window.ai_consent.setChecked(True)
        with patch.object(self.window, "_start") as start:
            self.window.prepare_hypotheses()
        start.assert_not_called()
        self.assertFalse(self.window.ai_consent.isChecked())
        self.assertEqual(self.window.ai_question.toPlainText(), HYPOTHESIS_QUESTION)
        self.assertIn("CUSTODY CHAIN: valid", self.window.ai_evidence.toPlainText())
        self.assertEqual(self.window.pages.currentIndex(), 9)

    def test_project_switch_clears_lab_inputs(self):
        self.window.lab_expected_hash.setText("a" * 64)
        self.window.custody_note.setText("note")
        self.window.project.setText("Case B")
        self.assertEqual(self.window.lab_expected_hash.text(), "")
        self.assertEqual(self.window.lab_evidence_path.text(), "")
        self.assertEqual(self.window.custody_note.text(), "")


if __name__ == "__main__":
    unittest.main()
