"""Offscreen checks that stored data, failures and background runs do not disturb or break the window."""

import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt" and os.environ["QT_QPA_PLATFORM"] == "offscreen":
    # Without this, Qt's offscreen platform finds no fonts on Windows; see test_language_theme_ui.py.
    os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts"))
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    from PySide6.QtCore import QCoreApplication, QEvent, Qt
    from PySide6.QtGui import QColor, QHelpEvent, QImage, QTextDocumentFragment
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QLabel, QTableWidget, QToolTip, QWidget
    from networkluki_cyberlab import i18n, intel, storage, ui
    from networkluki_cyberlab.storage import Store

PROJECT = "Local lab"
HUGE = 2 ** 64 - 1  # what a damaged or hostile NTFS boot sector, GPT or LiME header can contain
MARKUP = "<b>VERIFIED</b> Registrar <i>AB</i>"


def collection(seed, address="192.0.2.10", organization=None):
    """A minimal collector result: the seed and a second domain share one address."""
    edges = [{"source": ["domain", name], "relation": "resolves_to", "target": ["ip", address], "provenance": "dns"}
             for name in (seed, "shared.example")]
    sources = ["dns", "rdap"] if organization else ["dns"]
    if organization:
        edges.append({"source": ["domain", seed], "relation": "registrant", "target": ["organization", organization],
                      "provenance": "rdap"})
    return {"module": "intel", "seed": {"kind": "domain", "value": seed}, "started_at": "", "finished_at": "",
            "sources": ["dns"], "resolver": "9.9.9.9", "edges": edges, "errors": [], "stats": {}, "limitations": [],
            "observations": [{"kind": "domain", "value": seed, "provenance": source,
                              "payload": {"records": {"A": [address]}}} for source in sources],
            "coverage": [{"kind": "domain", "value": seed, "provenance": source, "direction": "out"}
                         for source in sources]}


class WindowTests(unittest.TestCase):
    """A window on a temporary store; an exception inside a Qt slot fails the test instead of being printed."""

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "data")
        self.slot_errors = []
        hook = patch.object(sys, "excepthook",
                            lambda kind, value, _trace: self.slot_errors.append(f"{kind.__name__}: {value}"))
        hook.start()
        self.addCleanup(hook.stop)
        self.windows = []
        self.window = self.open_window()

    def tearDown(self):
        QToolTip.hideText()
        for window in self.windows:
            if window.worker is not None:
                window.cancel_job()
                self.wait_idle(window)
            window.close()
            window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.windows, self.window = [], None
        i18n.set_language(i18n.DEFAULT_LANGUAGE)
        self.temp.cleanup()
        self.assertEqual(self.slot_errors, [])

    def open_window(self):
        window = ui.MainWindow(self.store)
        window.show()
        self.app.processEvents()
        self.windows.append(window)
        return window

    def wait_until(self, condition, message):
        deadline = time.monotonic() + 10
        while not condition() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.002)
        self.assertTrue(condition(), message)

    def wait_idle(self, window=None):
        window = window or self.window
        self.wait_until(lambda: window.worker is None, "Worker did not finish")

    def run_job(self, module, result):
        self.window._start(module, lambda cancel: result, ())
        self.wait_idle()

    def execute(self, statement, *parameters):
        with contextlib.closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute(statement, parameters)

    def tooltip_at(self, widget, position):
        """Send the event Qt sends when the pointer rests on a widget; return the tooltip label it opens, if any."""
        QToolTip.hideText()
        self.app.sendEvent(widget, QHelpEvent(QEvent.Type.ToolTip, position, widget.mapToGlobal(position)))
        self.app.processEvents()
        return next((label for label in self.app.topLevelWidgets()
                     if label.metaObject().className() == "QTipLabel" and label.isVisible()), None)


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class StoredDataTests(WindowTests):
    def test_integers_beyond_64_bits_break_neither_history_nor_startup(self):
        self.store.add_result(PROJECT, "web", {"url": "https://example.com/", "status": 200})
        self.run_job("disk_image", {"source_path": "disk.img", "boot": {"total_sectors": HUGE, "first_lba": -HUGE}})
        # A second window is a restart on a database that already holds the result.
        for window in (self.window, self.open_window()):
            self.assertEqual([window.history.item(row, 2).text() for row in range(window.history.rowCount())],
                             ["disk.img", "https://example.com/"])
            self.assertFalse(window.history.signalsBlocked())
            for row, expected in ((0, str(HUGE)), (1, "https://example.com/")):
                window.history.selectRow(row)
                self.app.processEvents()
                self.assertIn(expected, window.history_preview.toPlainText())
                self.assertTrue(window.history_export.isEnabled())
        self.assertEqual(self.window.history_record["result"]["url"], "https://example.com/")

    def test_no_table_converts_stored_values_to_qt_values(self):
        self.store.add_intel_watch(PROJECT, "example.com", 60, ["dns"], "9.9.9.9")
        self.store.add_task(PROJECT, "Check backups")
        self.execute("UPDATE intel_watchlist SET options = ?",
                     json.dumps({"sources": ["dns"], "resolver": "9.9.9.9", "future": HUGE}))
        window = self.open_window()
        self.assertEqual(window.intel_watch_table.item(0, 0).text(), "example.com")
        window.intel_watch_table.selectRow(0)
        window._change_intel_watch("toggle")
        self.assertFalse(self.store.list_intel_watches(PROJECT)[0]["enabled"])
        for table in window.findChildren(QTableWidget):
            for row in range(table.rowCount()):
                for column in range(table.columnCount()):
                    self.assertIsNone(table.item(row, column).data(Qt.ItemDataRole.UserRole))

    def test_a_failure_while_filling_a_table_does_not_leave_it_unusable(self):
        self.store.add_result(PROJECT, "web", {"status": 200})
        with patch.object(ui, "QTableWidgetItem", side_effect=RuntimeError("no memory")), \
                self.assertRaises(RuntimeError):
            self.window.refresh_history()
        self.window.refresh_history()
        self.window.history.selectRow(0)
        self.app.processEvents()
        self.assertEqual(self.window.history_record["result"], {"status": 200})

    def test_startup_error_without_a_message_names_its_type(self):
        with patch.object(ui, "MainWindow", side_effect=OverflowError()), patch.object(ui, "configure_application"), \
                patch.object(ui, "show_message") as message, self.assertLogs("networkluki_cyberlab.ui", "ERROR"):
            self.assertEqual(ui.launch(), 1)
        self.assertEqual(message.call_args.args[1:3], ("Could not start CyberLab", "OverflowError"))

    def test_overview_counts_only_what_the_captions_name(self):
        for module in ("network", "web", "code_review", "logs", "system", "intel", "assistant",
                       "forensics", "binary", "evidence", "disk_image", "utilities", "project", "source"):
            self.store.add_result(PROJECT, module, {"status": 0})
        self.window.refresh_history()
        self.assertEqual((self.window.stat_results.text(), self.window.stat_network.text(),
                          self.window.stat_files.text()), ("14", "2", "4"))


    def test_pasted_project_name_opens_the_stored_project(self):
        self.store.add_result("Case 1", "web", {"status": 200})
        self.window.project.setText("Case\u00a01")
        self.assertEqual(self.window.history.rowCount(), 1)
        self.run_job("evidence", {"operation": "acquisition", "source_path": "disk.raw", "sha256": "a" * 64})
        self.assertEqual(self.window.project.text(), "Case 1")  # shown when the job starts
        self.assertEqual(len(self.store.list_custody_events("Case 1")), 1)
        self.window.history.selectRow(0)
        self.app.processEvents()
        self.window.create_review_task()
        self.assertEqual([task["source_record_id"] for task in self.store.list_tasks("Case 1")],
                         [self.store.list_results("Case 1")[0]["id"]])

    def test_project_saved_under_a_pasted_name_stays_open_under_it(self):
        self.execute("INSERT INTO results(project, module, created_at, payload) VALUES ('Case\u00a01', 'web', '', '{}')")
        self.window.project.setText("Case\u00a01")
        self.assertEqual(self.window.project.text(), "Case\u00a01")
        self.assertEqual(self.window.history.rowCount(), 1)

    def test_damaged_custody_values_stop_neither_the_start_nor_the_verdict(self):
        """Open the window on a log with one event for every custody column and every type of value in it."""
        self.store.add_result(PROJECT, "web", {"status": 200})
        self.store.add_task(PROJECT, "Check backups")
        self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop", "a" * 64, record_id=1)
        with contextlib.closing(sqlite3.connect(self.store.path)) as connection, connection:
            # Damage does not respect the constraints of the table, so the copy has none.
            connection.execute("CREATE TABLE damaged AS SELECT * FROM custody_events")
            connection.execute("DROP TABLE custody_events")
            connection.execute("ALTER TABLE damaged RENAME TO custody_events")
            columns = [row[1] for row in connection.execute("PRAGMA table_info(custody_events)")]
        columns.remove("id")
        columns.remove("project")  # an event with another project is missing here; see test_storage_protection.py
        expected = 1
        for values, digests in ((("NULL", "7", "1.5", "''", "'text'", "x''", "x'00ff'"),
                                 {"a" * 16 + "…", "—", "7…", "1.5…", "…", "text…", "b''…", "b'\\x00\\xff'…"}),
                                (("CAST(x'ff' AS TEXT)",), {"b'\\xff'…"})):
            with self.subTest(values=values):
                for column in columns:
                    for value in values:
                        self.execute("INSERT INTO custody_events SELECT * FROM custody_events WHERE id = 1")
                        self.execute(f"UPDATE custody_events SET id = NULL, {column} = {value} "
                                     "WHERE rowid = (SELECT MAX(rowid) FROM custody_events)")
                        expected += 1
                window = self.open_window()
                self.assertEqual((window.history.rowCount(), window.tasks.rowCount()), (1, 1))
                self.assertEqual(window.custody_table.rowCount(), expected)
                self.assertLessEqual(digests, {window.custody_table.item(row, 5).text() for row in range(expected)})
                window.navigation.setCurrentRow(ui.LAB_PAGE)
                window.lab_tabs.setCurrentIndex(window.lab_tabs.count() - 1)
                with patch.object(ui, "show_message") as message:
                    window.verify_custody()
                self.assertEqual(message.call_args.args[1], "Custody chain invalid")
                self.assertTrue(window.custody_status.isVisible())
                self.assertTrue(window.custody_status.text().startswith("Chain INVALID · "), window.custody_status.text())

    def test_damaged_intelligence_rows_do_not_stop_the_start(self):
        self.store.add_result(PROJECT, "web", {"status": 200})
        self.store.ingest_intel(PROJECT, collection("example.com"))
        self.store.ingest_intel(PROJECT, collection("example.com", "192.0.2.20"))
        self.store.add_intel_watch(PROJECT, "example.com", 1440, ["dns"], "9.9.9.9")
        self.assertTrue(self.store.intel_changes(PROJECT))
        for table, column in (("intel_changes", "change"), ("intel_watchlist", "options")):
            with contextlib.closing(sqlite3.connect(self.store.path)) as connection:
                saved = connection.execute(f"SELECT id, {column} FROM {table}").fetchall()
            for value in ("7", "null", "[]", '{"type": 5}', "{"):
                with self.subTest(table=table, value=value):
                    self.execute(f"UPDATE {table} SET {column} = ?", value)
                    window = self.open_window()
                    self.assertEqual(window.history.rowCount(), 1)
                    self.assertIn("Could not read intelligence data", window.intel_pivots.toPlainText())
            for number, value in saved:
                self.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?", value, number)
        window = self.open_window()
        self.assertGreater(window.intel_changes_table.rowCount(), 0)
        self.assertEqual(window.intel_watch_table.rowCount(), 1)

    def test_undecodable_file_names_are_shown_as_they_are_saved(self):
        self.run_job("project", {"root": "r\udce4kning"})
        shown = json.loads(self.window.result_views["project"].toPlainText())
        self.assertEqual(shown, self.store.list_results(PROJECT)[0]["result"])
        self.assertIn("kning", shown["root"])
        self.assertNotIn("\udce4", shown["root"])


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class ProjectNameTests(WindowTests):
    """The header shows what is typed; everything else uses the name the project is stored under."""

    OLD = "Case\u00a012"  # stored by 0.3.0, which kept a no-break space
    PERSIAN = "\u067e\u0631\u0648\u0646\u062f\u0647\u200c\u0647\u0627"  # written with a zero-width non-joiner

    def store_as_before(self, *names):
        """Save one result under each name exactly as given, as 0.3.0 and earlier did."""
        with contextlib.closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.executemany("INSERT INTO results(project, module, created_at, payload) VALUES (?, 'web', '', '{}')",
                                   [(name,) for name in names])

    def projects(self):
        with contextlib.closing(sqlite3.connect(self.store.path)) as connection:
            return {row[0] for table in ("results", "tasks", "custody_events", "intel_entities", "intel_watchlist")
                    for row in connection.execute(f"SELECT project FROM {table}")}

    def type_text(self, text):
        """Insert one character at a time, as the keyboard does; nothing may change what is already there."""
        field = self.window.project
        for character in text:
            position, before = field.cursorPosition(), field.text()
            field.insert(character)
            self.assertEqual((field.text(), field.cursorPosition()),
                             (before[:position] + character + before[position:], position + 1))

    def shown_projects(self):
        return {record["project"] for record in self.window._table_records[self.window.history]}

    def use_every_page(self, name, stored):
        """Open a project under the given name and use each page; no action may fail, or do nothing."""
        window, earlier = self.window, len(self.store.list_results(stored))
        self.store.add_result(name, "evidence", {"source_path": "disk.raw"})
        self.store.ingest_intel(name, collection("example.com"))
        window.project.setText(name)
        window.history.selectRow(0)
        self.app.processEvents()
        with patch.object(ui, "show_message") as message:
            window.use_history_in_ai()
            self.assertIn("disk.raw", window.ai_evidence.toPlainText())
            window.create_review_task()
            window.tasks.selectRow(0)
            self.app.processEvents()
            window.toggle_task()
            window.lab_examiner.setText("Analyst")
            window.custody_evidence.setText("Laptop")
            window.add_custody_entry()
            window.verify_custody()
            self.assertIn("Chain VALID · entries: 1", window.custody_status.text())
            window.navigation.setCurrentRow(ui.INTEL_PAGE)
            window.intel_search.setText("shared.example")
            window.focus_intel_search()
            self.assertIn("shared.example", window.intel_details.toPlainText())
            window.intel_seed.setText("example.com")
            window.add_intel_watch()
            with patch.object(intel, "collect", side_effect=lambda seed, options, cancel=None: collection(seed)):
                window._intel_tick(force=True)
                self.wait_idle()
            self.assertNotEqual(window.intel_watch_table.item(0, 4).text(), "—")
            window.prepare_intel_ai()
            self.assertIn("PROJECT: " + stored.replace("\u00a0", r"\u00a0"), window.ai_evidence.toPlainText())
            self.assertEqual(window.project.text(), name)
            self.run_job("evidence", {"operation": "acquisition", "source_path": "disk.raw", "sha256": "a" * 64})
            self.assertEqual(window.project.text(), stored)
            window.verify_custody()
            self.assertIn("Chain VALID · entries: 2", window.custody_status.text())
        self.assertEqual([call.args[1:] for call in message.call_args_list], [])
        self.assertEqual((self.shown_projects(), self.projects()), ({stored}, {stored}))
        self.assertEqual(window.history.rowCount(), earlier + 3)
        self.assertEqual([task["status"] for task in self.store.list_tasks(stored)], ["done"])

    def test_name_stored_by_an_earlier_version_can_be_typed(self):
        self.store_as_before(self.OLD, self.PERSIAN, "Case 1")
        field, history = self.window.project, self.window.history
        for name in (self.OLD, self.PERSIAN):
            with self.subTest(name=ascii(name)):
                field.clear()
                self.type_text(name)
                self.assertEqual((self.shown_projects(), history.rowCount()), ({name}, 1))
                field.backspace()
                self.assertNotIn(name, self.shown_projects())
                self.type_text(name[-1])
                self.assertEqual((self.shown_projects(), history.rowCount()), ({name}, 1))
                QTest.keyClick(field, Qt.Key.Key_Return)
                self.assertEqual((field.text(), history.rowCount()), (name, 1))
                field.setText("Other")
                field.setText(name)  # pasted
                self.assertEqual((field.text(), self.shown_projects()), (name, {name}))
                self.run_job("web", {"status": 200})
                self.assertEqual((field.text(), history.rowCount()), (name, 2))
        self.assertEqual(self.projects(), {self.OLD, self.PERSIAN, "Case 1"})

    def test_switching_to_another_window_does_not_end_the_editing(self):
        self.store_as_before(self.OLD)
        field, other = self.window.project, QWidget()
        self.addCleanup(other.deleteLater)
        field.setFocus()
        self.window.activateWindow()
        self.wait_until(field.hasFocus, "The field did not get the keyboard focus")
        field.clear()
        self.type_text(self.OLD[:-1])
        other.show()
        other.activateWindow()
        self.wait_until(lambda: not field.hasFocus(), "The other window did not get the focus")
        self.window.activateWindow()
        self.wait_until(field.hasFocus, "The field did not get the focus back")
        self.type_text(self.OLD[-1])
        self.assertEqual((field.text(), self.shown_projects()), (self.OLD, {self.OLD}))
        # A switch that uses up the only signal for the end of the editing does not keep a typed variant in the header.
        field.setText("New\u00a0case")
        field.setModified(True)
        QTest.keyClick(field, Qt.Key.Key_End)
        field.insert("s")
        other.activateWindow()
        self.wait_until(lambda: not field.hasFocus(), "The other window did not get the focus")
        self.window.activateWindow()
        self.wait_until(field.hasFocus, "The field did not get the focus back")
        self.assertEqual(field.text(), "New\u00a0cases")
        QTest.keyClick(field, Qt.Key.Key_Tab)
        self.wait_until(lambda: not field.hasFocus(), "Tab did not leave the field")
        self.assertEqual(field.text(), "New cases")
        other.close()

    def test_every_page_uses_the_stored_name_while_the_header_shows_the_typed_one(self):
        self.use_every_page("Case\u00a01", "Case 1")

    def test_every_page_works_in_a_project_of_an_earlier_version(self):
        self.store_as_before(self.OLD)
        self.use_every_page(self.OLD, self.OLD)

    def test_views_follow_the_text_and_the_cursor_stays_until_editing_ends(self):
        self.store_as_before("AlphaGamma", "Alpha Gamma", "Alpha Beta Gamma")
        window, field = self.window, self.window.project
        field.setText("AlphaGamma")
        window.lab_expected_hash.setText("a" * 64)
        field.setCursorPosition(5)
        self.type_text("\u00a0")
        self.assertEqual(self.shown_projects(), {"Alpha Gamma"})
        self.assertEqual(window.lab_expected_hash.text(), "")  # it belongs to the previous project
        self.type_text("Beta ")
        self.assertEqual((field.text(), self.shown_projects()), ("Alpha\u00a0Beta Gamma", {"Alpha Beta Gamma"}))
        window.lab_expected_hash.setText("b" * 64)
        QTest.keyClick(field, Qt.Key.Key_Return)
        self.assertEqual((field.text(), field.cursorPosition()), ("Alpha Beta Gamma", len("Alpha Beta ")))
        self.assertEqual(window.lab_expected_hash.text(), "b" * 64)  # the project is still the same one
        # Characters that disappear before the cursor move it; Qt counts the folder symbol as two characters.
        for start in (field.editingFinished.emit, lambda: self.run_job("web", {"status": 200})):
            field.setText("  \U0001f4c1\u200b\u00a0Case 1  ")
            field.setCursorPosition(8)  # before "se 1"
            self.assertEqual(window.visible_project, "\U0001f4c1 Case 1")
            start()
            field.insert("|")
            self.assertEqual(field.text(), "\U0001f4c1 Ca|se 1")
        field.setText("Case 1  ")
        field.editingFinished.emit()
        self.assertEqual((field.text(), field.cursorPosition()), ("Case 1", 6))

    def test_name_entered_while_the_database_is_locked(self):
        self.store_as_before("Case 1")
        window, connect = self.window, sqlite3.connect
        with contextlib.closing(connect(self.store.path, isolation_level=None)) as lock, \
                patch.object(storage.sqlite3, "connect", lambda path, timeout: connect(path, timeout=0)):
            lock.execute("BEGIN EXCLUSIVE")
            with patch.object(ui, "LOGGER"), patch.object(ui, "show_message") as message:
                window.project.setText("Case\u00a01")
                window.project.editingFinished.emit()
                window._start("web", lambda cancel: {"status": 200}, ())
                window._intel_tick(force=True)
            self.assertIsNone(window.worker)
            self.assertEqual([call.args[1:3] for call in message.call_args_list],
                             [("Could not open the project", "database is locked"),
                              ("Could not read the watchlist", "database is locked")])
            self.assertIn("database is locked", window.history_count.text())
            self.assertEqual((window.project.text(), window.history.rowCount()), ("Case\u00a01", 0))
            window.lab_evidence_path.setText("disk.raw")
            lock.execute("ROLLBACK")
            window.navigation.setCurrentRow(5)  # the next page that needs the name looks it up
            self.assertEqual((window.project.text(), self.shown_projects()), ("Case\u00a01", {"Case 1"}))
            window.history.selectRow(0)
            self.app.processEvents()
            window.use_history_in_ai()
            self.assertIn('"project": "Case 1"', window.ai_evidence.toPlainText())
            self.run_job("web", {"status": 200})
            self.assertEqual(window.project.text(), "Case 1")
            self.assertEqual(window.lab_evidence_path.text(), "disk.raw")  # finding the stored name is no project change
            self.assertIn("saved to project Case 1.", window.result_summaries["web"].text())
            self.assertEqual((window.history.rowCount(), self.shown_projects()), (2, {"Case 1"}))
            # The actions in History work, or say why they do not, when the database is locked again.
            window.history.selectRow(0)
            self.app.processEvents()
            lock.execute("BEGIN EXCLUSIVE")
            with patch.object(ui, "LOGGER"), patch.object(ui, "show_message") as message:
                window.use_history_in_ai()
                self.assertIn('"status": 200', window.ai_evidence.toPlainText())
                window.create_review_task()
            message.assert_called_once_with(window, "Could not create review task", "database is locked")
            lock.execute("ROLLBACK")
        self.assertEqual(self.projects(), {"Case 1"})

    def test_project_switch_during_a_job_mixes_no_results(self):
        self.store_as_before(self.OLD, "Case 12", "Case 1")
        window = self.window
        for started, switched, stored, shown in ((self.OLD, "Case 12", self.OLD, False), ("Case 12", self.OLD, "Case 12", False),
                                                 ("Case\u00a01", self.OLD, "Case 1", False), (self.OLD, "Case\u00a01", self.OLD, False),
                                                 ("Case\u00a01", "Case\u202f1", "Case 1", True)):
            for fails in (False, True):
                with self.subTest(started=ascii(started), switched=ascii(switched), fails=fails):
                    window.project.setText(started)
                    count = len(self.store.list_results(stored))
                    gate = threading.Event()
                    self.addCleanup(gate.set)

                    def job(cancel):
                        gate.wait(10)
                        if fails:
                            raise RuntimeError("unreachable")
                        return {"status": 200}

                    with patch.object(ui, "show_message"), patch.object(ui, "LOGGER"):
                        window._start("web", job, ())
                        window.project.setText(switched)
                        gate.set()
                        self.wait_idle()
                    self.assertEqual(len(self.store.list_results(stored)), count + (not fails))
                    self.assertEqual("web" in window.last_records, shown and not fails)
                    self.assertEqual(bool(window.result_views["web"].toPlainText()), shown)
                    self.assertEqual(self.shown_projects(), {self.store.project_name(switched)})
        self.assertEqual(self.projects(), {self.OLD, "Case 12", "Case 1"})

    def test_automatic_run_does_not_change_a_name_that_is_being_typed(self):
        self.store_as_before(self.OLD, "Local lab")
        self.store.add_intel_watch("Case 1", "example.com", 60, ["dns"], "9.9.9.9")
        self.store.add_intel_watch("Local", "example.com", 60, ["dns"], "9.9.9.9")
        window, field = self.window, self.window.project
        for typed, rest, project in (("Case\u00a01", "2", self.OLD), ("Local ", "lab", "Local lab")):
            with self.subTest(typed=ascii(typed)):
                window.intel_auto.setChecked(True)
                field.clear()
                field.setFocus()
                self.type_text(typed)
                with patch.object(intel, "collect", side_effect=lambda seed, options, cancel=None: collection(seed)):
                    window.intel_timer.timeout.emit()
                    self.assertFalse(field.isEnabled())
                    self.wait_idle()
                self.assertEqual(self.shown_projects(), {window.active_project})  # the run is in the project it was read from
                self.assertIs(window.focusWidget(), field)
                self.type_text(rest)
                self.assertEqual((field.text(), self.shown_projects()), (typed + rest, {project}))
                QTest.keyClick(field, Qt.Key.Key_Return)
                self.assertEqual((field.text(), window.history.rowCount()), (project, 1))

    def test_intelligence_actions_without_a_project_say_what_is_missing(self):
        self.window.project.clear()
        with patch.object(ui, "LOGGER"), patch.object(ui, "show_message") as message:
            self.window._intel_tick(force=True)
            self.window.show_intel_graph(None)
        self.assertEqual([call.args[1:] for call in message.call_args_list],
                         [("Could not read the watchlist", "Project must be 1–100 printable characters")])
        self.assertIn("Could not build graph: Project must be", self.window.intel_pivots.toPlainText())

    def test_history_actions_never_ignore_a_click(self):
        window = self.window
        self.store.add_result(PROJECT, "web", {"status": 200})
        window.refresh_history()
        window.history.selectRow(0)
        self.app.processEvents()
        window.history_record["project"] = "Other"
        with patch.object(ui, "show_message") as message:
            window.history_task.click()
            window.history_ai.click()
        text = "The selected result belongs to another project. Select it again in History."
        self.assertEqual([call.args[1:] for call in message.call_args_list],
                         [("Could not create review task", text), ("Could not prepare AI input", text)])
        self.assertEqual((self.store.list_tasks(PROJECT), window.ai_evidence.toPlainText()), ([], ""))


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class UntrustedTextTests(WindowTests):
    def test_replace_question_shows_the_file_name_literally(self):
        self.store.ingest_intel(PROJECT, collection("example.com"))
        self.window.refresh_intel()
        questions = []

        def question(_parent, _title, text):
            questions.append(text)
            return ui.QMessageBox.StandardButton.No

        name = "a&lt;b&gt;c"  # Windows does not allow < and > in a file name
        (self.root / f"{name}.graphml").write_text("keep", encoding="utf-8")
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(self.root / name), "")), \
                patch.object(ui.QMessageBox, "question", side_effect=question):
            self.window.export_intel_graph()
        self.assertEqual([QTextDocumentFragment.fromHtml(text).toPlainText() for text in questions],
                         [f"{name}.graphml already exists. Replace it?"])

    def test_graph_tooltip_shows_markup_literally_and_opens_no_image(self):
        image = QImage(40, 40, QImage.Format.Format_RGB32)
        image.fill(QColor("#ff00ff"))
        marker = self.root / "marker.png"
        self.assertTrue(image.save(str(marker)))
        name = f'<img src="{marker.as_posix()}"><b>VERIFIED</b> Registrar AB'
        self.store.ingest_intel(PROJECT, collection("example.com", organization=name))
        self.window.navigation.setCurrentRow(ui.INTEL_PAGE)
        self.app.processEvents()
        view = self.window.intel_view
        node = next(item for item in view.nodes.values() if item.node["kind"] == "organization")
        self.assertEqual(node.node["value"], name)
        tip = self.tooltip_at(view.viewport(), view.mapFromScene(node.pos()))
        self.assertIsNotNone(tip)
        shown = tip.grab().toImage()
        magenta = sum(shown.pixelColor(x, y).name() == "#ff00ff"
                      for x in range(shown.width()) for y in range(shown.height()))
        self.assertEqual(magenta, 0, "the tooltip opened and drew the image named in the organization")
        for language in i18n.LANGUAGE_CODES:
            self.window.set_language(language)
            for item in view.scene().items():
                if item.toolTip():
                    self.assertTrue(item.toolTip().startswith("<qt>"), item.toolTip())
            text = QTextDocumentFragment.fromHtml(node.toolTip()).toPlainText()
            self.assertIn(f"organization: {name}\n", text)

    def test_collected_and_entered_text_is_plain_everywhere(self):
        self.store.add_result(PROJECT, "web", {"url": MARKUP})
        self.store.add_task(PROJECT, MARKUP)
        self.store.add_custody_event(PROJECT, "note", MARKUP, MARKUP, note=MARKUP)
        self.store.ingest_intel(PROJECT, collection("example.com", organization="Acme AB"))
        self.store.ingest_intel(PROJECT, collection("example.com", organization=MARKUP))
        self.window.refresh_history()
        for label in self.window.findChildren(QLabel):
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText, label.text())
        cells = 0
        for page, tabs, index, table in (
                (5, None, 0, self.window.history), (6, None, 0, self.window.tasks),
                (ui.LAB_PAGE, self.window.lab_tabs, 5, self.window.custody_table),
                (ui.INTEL_PAGE, self.window.intel_tabs, 1, self.window.intel_changes_table)):
            self.window.navigation.setCurrentRow(page)
            if tabs is not None:
                tabs.setCurrentIndex(index)
            self.app.processEvents()
            for row in range(table.rowCount()):
                for column in range(table.columnCount()):
                    item = table.item(row, column)
                    cells += MARKUP in item.text()
                    self.assertEqual(item.toolTip(), "")
                    self.assertIsNone(self.tooltip_at(table.viewport(), table.visualItemRect(item).center()))
        self.assertGreaterEqual(cells, 6)
        formats = []
        with patch.object(ui.QMessageBox, "exec", lambda dialog: formats.append((dialog.textFormat(), dialog.text()))):
            ui.show_message(self.window, "Could not complete the analysis", MARKUP)
        self.assertEqual(formats, [(Qt.TextFormat.PlainText, MARKUP)])


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class InterfaceTextTests(WindowTests):
    def test_linked_task_shows_its_evidence_reference(self):
        self.store.add_task(PROJECT, "Unrelated")
        record_id = self.store.add_result(PROJECT, "web", {"status": 503})
        self.window.refresh_history()
        self.window.history.selectRow(0)
        self.app.processEvents()
        self.window.create_review_task()
        self.window.tasks.selectRow(1)
        self.app.processEvents()
        self.assertEqual(self.window.task_evidence.text(), "This task has no linked evidence record.")
        self.window.tasks.selectRow(0)
        self.app.processEvents()
        self.assertIn(f"Linked evidence: history result #{record_id}.", self.window.task_evidence.text())
        self.window.set_language("sv")
        self.assertIn(f"Kopplat underlag: historikresultat #{record_id}.", self.window.task_evidence.text())

    def test_every_template_can_be_filled_whatever_its_fields_are_called(self):
        # One entry holds literal JSON, whose braces only look like a field.
        templates = [text for text in i18n.SWEDISH
                     if i18n.fields(text) and all(map(str.isidentifier, i18n.fields(text)))]
        self.assertGreater(len(templates), 20)
        for template in [*templates, "{self} {text} {source} {widget}"]:
            values = {name: f"<{name}>" for name in i18n.fields(template)}
            with self.subTest(template=template):
                expected = template.format(**values)
                self.assertEqual(i18n.tr(template, **values), expected)
                self.assertEqual(str(i18n.Text(template, **values)), expected)
                self.window._set_text(self.window.custody_status, template, **values)
                self.assertEqual(self.window.custody_status.text(), expected)
                self.window._set_status(template, **values)
                self.assertEqual(self.window.status.text(), expected)

    def test_view_texts_follow_the_language_but_results_are_never_replaced(self):
        view = self.window.result_views["utilities"]
        for before, after in (("same", "same"), ("old", "new")):
            self.window.diff_before.setPlainText(before)
            self.window.diff_after.setPlainText(after)
            self.window.start_diff()
            self.wait_idle()
            if before == after:
                self.assertEqual(view.toPlainText(), "No differences.")
                self.window.set_language("sv")
                self.assertEqual(view.toPlainText(), "Inga skillnader.")
        diff = view.toPlainText()
        self.assertIn("+new", diff)
        self.window.set_language("en")
        self.assertEqual(view.toPlainText(), diff)

        view = self.window.result_views["forensics"]
        self.window.set_language("sv")
        self.window._start("forensics", lambda cancel: cancel.wait(5) and None, ())
        self.window.cancel_job()
        self.wait_idle()
        self.assertEqual(view.toPlainText(), "Åtgärden avbröts")
        self.window.set_language("en")
        self.assertEqual(view.toPlainText(), "Operation cancelled")
        self.run_job("forensics", {"sha256": "ab"})
        self.window.set_language("sv")
        self.assertEqual(json.loads(view.toPlainText()), {"sha256": "ab"})
        self.window.project.setText("Another case")  # clears the views of the previous project
        self.window.set_language("en")
        self.assertEqual(view.toPlainText(), "")

    def test_copy_output_keeps_the_clipboard_when_there_is_no_output(self):
        clipboard = QApplication.clipboard()
        clipboard.setText("keep me")
        self.run_job("utilities", {"changed": False, "diff": ""})
        self.assertFalse(self.window.copy_utility.isEnabled())
        self.window.copy_utility.click()
        self.assertEqual(clipboard.text(), "keep me")
        self.run_job("utilities", {"changed": True, "diff": "+line"})
        self.window.copy_utility.click()
        self.assertEqual(clipboard.text(), "+line")

    def test_change_types_and_shared_infrastructure_are_translated_on_screen_only(self):
        source = Path(storage.__file__).read_text(encoding="utf-8")
        codes = set(re.findall(r'"type": "((?:relation|observation)_\w+)"', source))
        self.assertGreaterEqual(codes, {"relation_added", "relation_ended", "observation_changed"})
        labels = [code.replace("_", " ") for code in codes]
        labels += [text for _path, label, strength in intel.PIVOT_PATHS for text in (label, strength)]
        self.assertEqual([text for text in labels if text not in i18n.SWEDISH], [])

        for address in ("192.0.2.10", "192.0.2.20"):
            self.store.ingest_intel(PROJECT, collection("example.com", address))
        self.window.set_language("sv")
        self.window.navigation.setCurrentRow(ui.INTEL_PAGE)
        table = self.window.intel_changes_table
        self.assertEqual({table.item(row, 3).text() for row in range(table.rowCount())},
                         {"relation tillkom", "relation upphörde", "observation ändrades"})
        self.assertIn("[medel] delad IP-adress: 192.0.2.20 — 2 domäner", self.window.intel_pivots.toPlainText())
        self.window.prepare_intel_ai()
        self.assertIn("[medium] shared IP address: 192.0.2.20", self.window.ai_evidence.toPlainText())
        self.window.set_language("en")
        self.assertIn("relation ended", {table.item(row, 3).text() for row in range(table.rowCount())})

    def test_counted_messages_read_correctly_for_one_item(self):
        self.store.add_result(PROJECT, "web", {"status": 200})
        self.store.add_task(PROJECT, "Check backups")
        self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop")
        self.window.refresh_history()
        self.run_job("models", {"models": ["local:latest"]})
        expected = {
            "en": ("Results: 1 · Local lab", "Open: 1 · Done: 0 · Overdue: 0", "Custody entries: 1 · ",
                   "Models available: 1. ", "Chain VALID · entries: 1 · "),
            "sv": ("Resultat: 1 · Local lab", "Öppna: 1 · Klara: 0 · Försenade: 0", "Poster i beviskedjan: 1 · ",
                   "Tillgängliga modeller: 1. ", "Kedjan GILTIG · poster: 1 · "),
        }
        for language, texts in expected.items():
            window = self.window
            window.set_language(language)
            window.custody_view = None  # show the neutral line again instead of the previous verdict
            window.refresh_custody()
            shown = [window.history_count.text(), window.task_summary.text(), window.custody_status.text(),
                     window.ai_model_status.text()]
            window.verify_custody()
            shown.append(window.custody_status.text())
            for text, start in zip(shown, texts):
                self.assertTrue(text.startswith(start), f"{text!r} does not start with {start!r}")
        for source, swedish in i18n.SWEDISH.items():
            for text in (source, swedish):
                self.assertNotRegex(text, r"\{(versions|entries|events)\} \w|\((s|er)\)")


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class RefreshTests(WindowTests):
    def test_language_change_keeps_selections_and_the_open_preview(self):
        for number in range(3):
            self.store.add_result(PROJECT, "web", {"status": number, "lines": list(range(200))})
            self.store.add_task(PROJECT, f"Task {number}")
        for seed in ("example.com", "example.net"):
            self.store.add_intel_watch(PROJECT, seed, 60, ["dns"], "9.9.9.9")
        window = self.window
        window.navigation.setCurrentRow(5)
        window.history.selectRow(1)
        window.tasks.selectRow(2)
        window.intel_watch_table.selectRow(1)
        self.app.processEvents()
        window.history_preview.verticalScrollBar().setValue(40)
        record, task, preview = window.history_record, window.task_record, window.history_preview.toPlainText()
        for language, state in (("sv", "Öppen"), ("en", "Open")):
            window.set_language(language)
            self.app.processEvents()
            self.assertEqual((window.history_record, window.task_record), (record, task))
            self.assertEqual((window.history.currentRow(), window.tasks.currentRow(),
                              window.intel_watch_table.currentRow()), (1, 2, 1))
            self.assertEqual([len(table.selectionModel().selectedRows())
                              for table in (window.history, window.tasks, window.intel_watch_table)], [1, 1, 1])
            self.assertEqual(window.history_preview.toPlainText(), preview)
            self.assertEqual(window.history_preview.verticalScrollBar().value(), 40)
            self.assertTrue(window.history_export.isEnabled() and window.history_ai.isEnabled()
                            and window.history_task.isEnabled() and window.task_toggle.isEnabled())
            self.assertEqual(window.tasks.item(2, 3).text(), state)
        window.project.setText("Another case")
        self.assertIsNone(window.history_record)
        self.assertIsNone(window.task_record)
        self.assertEqual(window.history_preview.toPlainText(), "")
        self.assertFalse(window.history_export.isEnabled() or window.task_toggle.isEnabled())

    def test_custody_verdict_stays_until_the_log_changes(self):
        for note in ("sealed", "opened"):
            self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop", note=note)
        window = self.window
        window.refresh_custody()
        self.execute("UPDATE custody_events SET note = 'tampered' WHERE sequence = 1")
        with patch.object(ui, "show_message"):
            window.verify_custody()
        self.assertIn("Chain INVALID · Event 1 content", window.custody_status.text())
        self.assertEqual(window.custody_table.item(0, 6).text(), "tampered")
        window.set_language("sv")
        self.assertIn("Kedjan OGILTIG · Event 1 content", window.custody_status.text())
        self.run_job("web", {"status": 200})  # finishing an unrelated job refreshes every table
        self.assertIn("Kedjan OGILTIG", window.custody_status.text())
        window.set_language("en")
        # A verdict says nothing about entries added later, or about another project.
        self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop", note="sealed again")
        window.refresh_custody()
        self.assertIn("run Verify chain", window.custody_status.text())
        with patch.object(ui, "show_message"):
            window.verify_custody()
        window.project.setText("Another case")
        self.assertEqual(window.custody_status.text(), "No custody entries yet.")

    def test_clearing_the_project_leaves_no_graph_to_export(self):
        self.store.ingest_intel(PROJECT, collection("example.com"))
        self.window.navigation.setCurrentRow(ui.INTEL_PAGE)
        self.assertEqual(len(self.window.intel_view.nodes), 3)
        self.window.project.setText("")
        self.assertEqual((self.window.intel_view.nodes, self.window.intel_view.scene().items()), ({}, []))
        with patch.object(ui, "show_message") as message:
            self.window.export_intel_graph()
        self.assertEqual(message.call_args.args[1], "Nothing to export")


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class JobTests(WindowTests):
    def watch(self, *seeds):
        for seed in seeds:
            self.store.add_intel_watch(PROJECT, seed, 60, ["dns"], "9.9.9.9")
        self.window.refresh_intel()

    def run_due_items(self, collect, exec_dialog):
        """Let a fast timer collect every due item while a modal dialog would keep its own event loop running."""
        window = self.window
        with patch.object(intel, "collect", side_effect=collect), patch.object(ui.QMessageBox, "exec", exec_dialog):
            window.intel_auto.setChecked(True)
            window.intel_timer.setInterval(1)
            try:
                self.wait_until(lambda: window.worker is None and all(
                    item["last_run_at"] for item in self.store.list_intel_watches(PROJECT)), "Items were not collected")
            finally:
                window.intel_auto.setChecked(False)
                window.intel_timer.setInterval(60_000)
            self.wait_idle()

    def test_unattended_failures_open_no_dialog(self):
        window, dialogs = self.window, []

        def never_answered(dialog):
            dialogs.append(dialog.text())
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                self.app.processEvents()
            return 0

        def broken(seed, options, cancel=None):
            raise RuntimeError(f"collector failed for {seed}")

        self.watch("a.example", "b.example", "c.example")
        with self.assertLogs("networkluki_cyberlab.ui", "WARNING"):
            self.run_due_items(broken, never_answered)
        self.assertEqual(dialogs, [])
        self.assertEqual(window.status.text(),
                         "Automatic collection: Could not complete the analysis: collector failed for c.example")
        self.assertEqual(window.result_summaries["intel"].text(), "The analysis could not be completed.")
        self.assertEqual(window.result_views["intel"].toPlainText(), "collector failed for c.example")
        self.assertIn("c.example · Could not complete the analysis", window.intel_auto_problem.text())
        self.assertFalse(window.intel_auto_problem.isHidden())
        window.set_language("sv")
        self.assertIn("Kunde inte slutföra analysen", window.intel_auto_problem.text())
        self.assertIn("Automatisk insamling: ", window.status.text())
        window.set_language("en")

        # Errors while merging or saving the collection are reported the same way.
        for method, title in (("ingest_intel", "Graph not updated"), ("add_result", "Could not save the result")):
            self.execute("UPDATE intel_watchlist SET last_run_at = NULL, next_run_at = '2020-01-01T00:00:00+00:00' "
                         "WHERE value = 'a.example'")
            with self.subTest(method=method), patch.object(self.store, method, side_effect=OSError("disk full")), \
                    self.assertLogs("networkluki_cyberlab.ui", "ERROR"):
                self.run_due_items(lambda seed, options, cancel=None: collection(seed), never_answered)
                self.assertEqual(dialogs, [])
                self.assertEqual(window.status.text(), f"Automatic collection: {title}: disk full")
                self.assertTrue(window.result_summaries["intel"].text().endswith(f" {title}: disk full"))
        window.project.setText("Another case")  # the note names a seed of the previous project
        self.assertTrue(window.intel_auto_problem.isHidden())

    def test_values_that_were_not_stored_are_named_in_the_summary(self):
        found = collection("example.com")
        found["observations"].append({"kind": "domain", "value": "shared.example", "provenance": "dns",
                                      "payload": {"records": "x" * 300_000}})
        self.run_job("intel", found)
        self.assertIn(" Values not stored: 1 · listed under graph_update.skipped.",
                      self.window.result_summaries["intel"].text())
        skipped = self.window.last_records["intel"]["result"]["graph_update"]["skipped"]
        self.assertEqual([item["subject"] for item in skipped], ["shared.example"])
        self.window.set_language("sv")
        self.assertIn("Värden som inte sparades: 1", self.window.result_summaries["intel"].text())

    def test_a_run_started_with_the_button_still_shows_its_failure(self):
        self.watch("example.com")
        dialogs = []

        def exec_dialog(dialog):  # as in Qt, the finished signal arrives while the dialog is open
            dialogs.append(dialog.windowTitle())
            self.wait_idle()
            return 0

        with patch.object(ui.QMessageBox, "exec", exec_dialog), self.assertLogs("networkluki_cyberlab.ui"), \
                patch.object(self.store, "ingest_intel", side_effect=OSError("disk full")), \
                patch.object(intel, "collect", side_effect=lambda seed, options, cancel=None: collection(seed)):
            self.window._intel_tick(force=True)
            self.wait_until(lambda: "intel" in self.window.last_records, "The result was not shown")
        self.assertEqual(dialogs, ["Graph not updated"])
        self.assertTrue(self.window.intel_auto_problem.isHidden())
        self.assertEqual(self.window.last_records["intel"]["result"]["watchlist_item"],
                         self.store.list_intel_watches(PROJECT)[0]["id"])

    def test_result_that_could_not_be_saved_can_still_be_used_in_ai(self):
        def exec_dialog(_dialog):
            self.wait_idle()
            return 0

        with patch.object(ui.QMessageBox, "exec", exec_dialog), self.assertLogs("networkluki_cyberlab.ui"), \
                patch.object(self.store, "add_result", side_effect=OSError("disk full")):
            self.window._start("web", lambda cancel: {"status": 200}, ())
            self.wait_until(lambda: self.window.export_buttons["web"].isEnabled(), "The result was not shown")
        self.assertTrue(self.window.explain_buttons["web"].isEnabled())
        self.window.explain_buttons["web"].click()
        self.assertIn('"status": 200', self.window.ai_evidence.toPlainText())

    def test_watchlist_table_shows_the_schedule_after_the_run(self):
        self.watch("example.com")
        table = self.window.intel_watch_table
        for collect, dialogs in ((lambda seed, options, cancel=None: collection(seed), 0),
                                 (RuntimeError("unreachable"), 1)):
            self.execute("UPDATE intel_watchlist SET last_run_at = NULL, next_run_at = '2020-01-01T00:00:00+00:00'")
            self.window.refresh_intel()
            self.assertEqual(table.item(0, 4).text(), "—")
            with patch.object(intel, "collect", side_effect=collect), patch.object(ui, "show_message") as message:
                self.window._intel_tick(force=True)
                self.wait_idle()
            self.assertEqual(message.call_count, dialogs)
            stored = self.store.list_intel_watches(PROJECT)[0]
            self.assertIsNotNone(stored["last_run_at"])
            self.assertEqual((table.item(0, 4).text(), table.item(0, 5).text()),
                             (stored["last_run_at"][:19], stored["next_run_at"][:19]))

    def start_timed_run(self, gate):
        def collect(seed, options, cancel=None):
            gate.wait(10)
            return collection(seed)

        self.addCleanup(gate.set)
        self.execute("UPDATE intel_watchlist SET next_run_at = '2020-01-01T00:00:00+00:00'")
        self.window.intel_auto.setChecked(True)
        patcher = patch.object(intel, "collect", side_effect=collect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.window.intel_timer.timeout.emit()
        self.assertIsNotNone(self.window.worker)

    def test_automatic_run_gives_the_keyboard_focus_back(self):
        window = self.window
        self.watch("example.com")
        window.navigation.setCurrentRow(9)
        # Every field is locked during a job. No other control may receive what is typed meanwhile.
        for field in (window.ai_question, window.project):
            gate = threading.Event()
            field.setFocus()
            self.start_timed_run(gate)
            self.assertFalse(field.isEnabled())
            self.assertIsNone(window.focusWidget())
            gate.set()
            self.wait_idle()
            self.assertIs(window.focusWidget(), field)
        # Focus is not taken back from a control the user chose during the run, and cancelling restores it too.
        gate = threading.Event()
        window.ai_question.setFocus()
        self.start_timed_run(gate)
        window.navigation.setFocus()
        gate.set()
        self.wait_idle()
        self.assertIs(window.focusWidget(), window.navigation)
        gate = threading.Event()
        window.ai_question.setFocus()
        self.start_timed_run(gate)
        window.cancel_button.setFocus()
        window.cancel_button.click()
        self.assertIsNone(window.focusWidget())
        gate.set()
        self.wait_idle()
        self.assertIs(window.focusWidget(), window.ai_question)

    def test_automatic_run_keeps_the_history_record_being_read(self):
        window = self.window
        record_id = self.store.add_result(PROJECT, "web", {"status": 503, "lines": list(range(200))})
        self.watch("example.com")
        window.navigation.setCurrentRow(5)
        window.history.selectRow(0)
        self.app.processEvents()
        window.history_preview.verticalScrollBar().setValue(30)
        gate = threading.Event()
        gate.set()
        self.start_timed_run(gate)
        self.wait_idle()
        self.assertEqual(window.history.rowCount(), 2)  # the run was added above it
        self.assertEqual((window.history_record["id"], window.history.currentRow()), (record_id, 1))
        self.assertIn('"status": 503', window.history_preview.toPlainText())
        self.assertEqual(window.history_preview.verticalScrollBar().value(), 30)
        self.assertTrue(window.history_task.isEnabled())


if __name__ == "__main__":
    unittest.main()
