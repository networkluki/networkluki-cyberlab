"""Evidence protection, custody verification, project names and stored text that is not valid UTF-8."""

from contextlib import closing
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from networkluki_cyberlab import __main__ as command_line
from networkluki_cyberlab import development, forensic_lab, forensics, storage
from networkluki_cyberlab.storage import Store

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    from PySide6.QtCore import QCoreApplication, QEvent
    from PySide6.QtWidgets import QApplication
    from networkluki_cyberlab import ui

NO_BREAK_NAME = "Case\u00a01"


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.store = Store(self.root / "data")

    def execute(self, statement, parameters=()):
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute(statement, parameters)

    def rows(self, statement, parameters=()):
        with closing(sqlite3.connect(self.store.path)) as connection:
            return connection.execute(statement, parameters).fetchall()


class CustodyVerificationTests(StoreTestCase):
    def test_any_damaged_value_is_listed_and_makes_the_chain_invalid(self):
        self.store.add_result("case", "evidence", {})
        for number in range(3):
            self.store.add_custody_event("case", "note", "Alice", "disk.raw", "a" * 64, "ok", record_id=1)
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute("PRAGMA synchronous = OFF")
            # Damage does not respect the constraints of the table, so the copy has none.
            connection.execute("CREATE TABLE intact AS SELECT * FROM custody_events")
            connection.execute("DROP TABLE custody_events")
            connection.execute("CREATE TABLE custody_events AS SELECT * FROM intact")
            connection.commit()
            self.assertTrue(self.store.verify_custody_chain("case")["valid"])
            columns = [row[1] for row in connection.execute("PRAGMA table_info(custody_events)") if row[1] != "id"]
            self.assertEqual(len(columns), 11)
            for column in columns:
                for value in ("NULL", "7", "1.5", "9e999", "''", "'text'", "x''", "x'00ff'", "CAST(x'ff' AS TEXT)"):
                    with self.subTest(column=column, value=value):
                        connection.execute(f"UPDATE custody_events SET {column} = {value} WHERE id = 2")
                        connection.commit()
                        self.assertEqual(len(self.store.list_custody_events("case")), 2 if column == "project" else 3)
                        self.assertFalse(self.store.verify_custody_chain("case")["valid"])
                    connection.execute("DELETE FROM custody_events")
                    connection.execute("INSERT INTO custody_events SELECT * FROM intact")
            connection.commit()
        self.assertTrue(self.store.verify_custody_chain("case")["valid"])

    def test_event_that_cannot_be_hashed_is_reported_and_stays_reported(self):
        for number in range(3):
            self.store.add_custody_event("case", "acquired", "Alice", f"disk{number}.raw", "a" * 64, "ok")
        self.execute("UPDATE custody_events SET note = X'6F6B', entry_hash = '' WHERE sequence = 3")
        chain = self.store.verify_custody_chain("case")
        self.assertFalse(chain["valid"])
        self.assertIn("Event 3 content cannot be hashed", " ".join(chain["problems"]))
        self.assertIn("Event 3 does not have a valid SHA-256 entry hash", " ".join(chain["problems"]))
        # Later entries must not hide the damaged one, or it could be edited under an unchanged head hash.
        for _ in range(2):
            self.store.add_custody_event("case", "analyzed", "Bob", "disk2.raw")
        chain = self.store.verify_custody_chain("case")
        self.assertFalse(chain["valid"])
        self.assertEqual(chain["events"], 5)
        self.assertIn("Event 4 does not link", " ".join(chain["problems"]))

    def test_entry_hashes_must_be_sha256(self):
        self.store.add_custody_event("case", "acquired", "Alice", "disk.raw")
        original = self.rows("SELECT entry_hash FROM custody_events")[0][0]
        for damaged in ("", "0" * 63, original.upper(), original + "\n", original.encode()):
            with self.subTest(damaged=damaged):
                self.execute("UPDATE custody_events SET entry_hash = ?", (damaged,))
                chain = self.store.verify_custody_chain("case")
                self.assertFalse(chain["valid"])
                self.assertIn("valid SHA-256 entry hash", " ".join(chain["problems"]))
        self.execute("UPDATE custody_events SET entry_hash = ?", (original,))
        self.assertTrue(self.store.verify_custody_chain("case")["valid"])

    def test_chain_written_by_earlier_versions_still_verifies(self):
        # Entry hashes calculated by CyberLab 0.2.0 for these exact rows.
        hashes = ("43a7c85f4c2d77f6890426990a561e3d7789a56545a8ce65d4867e05b17c576b",
                  "ae016454ce9221b848ffad3034190311ba51d56b46600736962e9642664079b9")
        insert = ("INSERT INTO custody_events(project, sequence, created_at, action, examiner, evidence, evidence_sha256, "
                  "note, record_id, previous_hash, entry_hash) VALUES ('Fall Å', ?, ?, ?, 'Åsa Öberg', ?, ?, ?, NULL, ?, ?)")
        self.execute(insert, (1, "2026-11-20T08:15:00.123456+00:00", "acquired", '/case/disk "1".raw', "ab" * 32, "",
                              "0" * 64, hashes[0]))
        self.execute(insert, (2, "2026-11-20T09:00:00+00:00", "transferred", "Laptop, påse 12", None,
                              "Till labbet \\ hylla 3", hashes[0], hashes[1]))
        chain = self.store.verify_custody_chain("Fall Å")
        self.assertEqual((chain["valid"], chain["events"], chain["head_hash"], chain["problems"]), (True, 2, hashes[1], []))
        added = self.store.add_custody_event("Fall Å", "note", "Åsa Öberg", "Laptop")
        self.assertEqual(added["previous_hash"], hashes[1])
        self.assertTrue(self.store.verify_custody_chain("Fall Å")["valid"])


class EvidenceExportTests(StoreTestCase):
    def evidence(self, name, folder=None):
        path = (folder or self.root) / name
        path.write_bytes(b"original evidence")
        return path

    def record(self, path, analyze=forensic_lab.acquire_evidence):
        record_id = self.store.add_result("case", "evidence", analyze(str(path)))
        return next(item for item in self.store.list_results("case") if item["id"] == record_id)

    def assert_protected(self, record, destination):
        with self.assertRaisesRegex(ValueError, "analyzed source"):
            self.store.export_result(record, destination)
        with self.assertRaisesRegex(ValueError, "analyzed source"):
            self.store.export_text_report("# Case report", destination,
                                          protected_sources=self.store.source_paths("case"))
        self.assertEqual(destination.read_bytes(), b"original evidence")

    def test_exports_cannot_replace_evidence_whose_stored_name_is_escaped(self):
        for name in ("Screenshot at 10.00.00\u202fAM.png", "no\u00a0break.bin", "tag\U000e0041.bin"):
            with self.subTest(name=ascii(name)):
                path = self.evidence(name)
                record = self.record(path)
                self.assertNotEqual(record["result"]["source_path"], str(path))
                self.assert_protected(record, path)

    @unittest.skipUnless(os.name == "posix", "File names are byte strings only on POSIX")
    def test_exports_cannot_replace_evidence_with_an_undecodable_name(self):
        try:
            path = self.evidence(os.fsdecode(b"r\xe4kning.bin"))
        except OSError as exc:
            self.skipTest(f"The file system accepts only UTF-8 names: {exc}")
        for analyze in (forensic_lab.acquire_evidence, forensics.analyze_file):
            with self.subTest(analyze=analyze.__name__):
                self.assert_protected(self.record(path, analyze), path)

    def test_exports_cannot_replace_ordinary_evidence_or_its_other_names(self):
        path = self.evidence("disk.raw")
        record = self.record(path)
        self.assert_protected(record, path)
        self.assert_protected(record, self.root / "data" / ".." / "disk.raw")
        alias = self.root / "alias.raw"
        try:
            os.link(path, alias)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Hard links are not available: {exc}")
        self.assert_protected(record, alias)

    def test_evidence_selected_through_a_linked_folder_is_recognized(self):
        folder, link = self.root / "evidence", self.root / "link"
        folder.mkdir()
        path = self.evidence("shot\u202f1.png", folder)
        try:
            link.symlink_to(folder, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symbolic links are not available: {exc}")
        self.assert_protected(self.record(path), link / path.name)
        self.store = Store(self.root / "second")
        self.assert_protected(self.record(link / path.name), path)

    def test_long_paths_that_the_lab_truncated_are_recognized(self):
        folder = self.root
        while len(str(folder)) < 1100:
            folder /= "n" * 100
        try:
            folder.mkdir(parents=True)
            path = self.evidence("disk.raw", folder)
        except OSError as exc:
            self.skipTest(f"Long paths are not available: {exc}")
        record = self.record(path)
        self.assertTrue(record["result"]["source_path"].endswith("[truncated]"))
        self.assert_protected(record, path)
        self.store.export_text_report("new", folder / "report.md", protected_sources=self.store.source_paths("case"))
        self.assertEqual((folder / "report.md").read_text(encoding="utf-8"), "new")

    def test_other_files_can_still_be_written_and_replaced(self):
        path = self.evidence("shot\u202f1.png")
        record = self.record(path)
        previous = self.root / "report\u202f1.md"
        for text in ("first", "second"):
            self.store.export_text_report(text, previous, protected_sources=self.store.source_paths("case"))
            self.assertEqual(previous.read_text(encoding="utf-8"), text)
        self.store.export_result(record, self.root / "result.json")
        self.store.export_result(record, self.root / "result.json")
        self.assertEqual(path.read_bytes(), b"original evidence")

    def test_source_paths_cover_every_result_of_only_this_project(self):
        paths = [f"/case/{number}.bin" for number in range(5)]
        for source in paths:
            self.store.add_result("case", "evidence", {"source_path": source})
        self.store.add_result("case", "evidence", {"source_path": paths[0]})
        self.store.add_result("case", "network", {"target": "192.0.2.1"})
        self.store.add_result("case", "evidence", {"source_path": 7})
        self.store.add_result("other", "evidence", {"source_path": "/other.bin"})
        self.execute("INSERT INTO results(project, module, created_at, payload) VALUES ('case', 'evidence', '', '{broken')")
        self.assertEqual(sorted(self.store.source_paths("case")), paths)


class UndecodableNameTests(StoreTestCase):
    RESULT = {"source_path": "/old disk/r\udce4kning", "manifests": ["r\udce4kning/package.json"], "\udcff": ["å", "\\"]}
    STORED = {"source_path": "/old disk/r\\udce4kning", "manifests": ["r\\udce4kning/package.json"], "\\udcff": ["å", "\\"]}

    def test_result_is_saved_and_exported_with_visible_escapes(self):
        self.store.add_result("lab", "project", self.RESULT)
        self.assertEqual(self.store.list_results("lab")[0]["result"], self.STORED)
        destination = self.root / "inventory.json"
        self.store.export_result({"id": 1, "result": self.RESULT}, destination)
        self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["record"]["result"], self.STORED)

    def test_size_limit_applies_to_the_escaped_text(self):
        with patch.object(storage, "MAX_RESULT_BYTES", 60), self.assertRaisesRegex(ValueError, "storage limit"):
            self.store.add_result("lab", "project", {"name": "\udce4" * 10})

    @unittest.skipUnless(os.name == "posix", "File names are byte strings only on POSIX")
    def test_project_inventory_with_an_undecodable_folder_is_saved(self):
        project = self.root / "project"
        folder = project / os.fsdecode(b"r\xe4kning")
        try:
            folder.mkdir(parents=True)
        except OSError as exc:
            self.skipTest(f"The file system accepts only UTF-8 names: {exc}")
        (folder / "package.json").write_text("{}", encoding="utf-8")
        self.store.add_result("lab", "project", development.inspect_project(str(project)))
        self.assertEqual(self.store.list_results("lab")[0]["result"]["manifests"], ["r\\udce4kning/package.json"])


class ProjectNameTests(StoreTestCase):
    COLLECTION = {"seed": {"kind": "domain", "value": "example.com"},
                  "observations": [{"kind": "domain", "value": "example.com", "provenance": "dns", "payload": {"A": []}}],
                  "edges": []}

    def use_every_page(self, name):
        """Save and read through each kind of record; return the names the rows were stored under."""
        record_id = self.store.add_result(name, "evidence", {"source_path": "/case/disk.raw"})
        event = self.store.add_custody_event(name, "acquired", "Alice", "disk.raw", record_id=record_id)
        task_id = self.store.add_task(name, "Review", source_record_id=record_id)
        self.store.set_task_status(name, task_id, "done")
        self.store.ingest_intel(name, self.COLLECTION)
        watch_id = self.store.add_intel_watch(name, "example.com", 60, ["dns"], "1.1.1.1")
        self.store.update_intel_watch(name, watch_id, enabled=False)
        self.assertIn(record_id, [record["id"] for record in self.store.list_results(name)])
        self.assertEqual([item["entry_hash"] for item in self.store.list_custody_events(name)], [event["entry_hash"]])
        self.assertTrue(self.store.verify_custody_chain(name)["valid"])
        self.assertEqual([task["id"] for task in self.store.list_tasks(name)], [task_id])
        self.assertEqual(self.store.task_counts(name)["done"], 1)
        self.assertEqual(self.store.source_paths(name), ["/case/disk.raw"])
        entity_id = self.store.intel_find(name, "example.com")
        self.assertEqual(self.store.intel_entity(name, entity_id)["value"], "example.com")
        self.assertEqual(len(self.store.intel_graph(name)["nodes"]), 1)
        self.assertEqual(len(self.store.intel_export(name)["nodes"]), 1)
        self.assertEqual(self.store.intel_changes(name), [])
        self.assertEqual([watch["id"] for watch in self.store.list_intel_watches(name)], [watch_id])
        return {row[0] for table in ("results", "custody_events", "tasks", "intel_entities", "intel_watchlist")
                for row in self.rows(f"SELECT project FROM {table}")}

    def test_pasted_name_joins_the_project_with_the_plain_name(self):
        self.store.add_result("Case 1", "network", {"target": "192.0.2.1"})
        for number, pasted in enumerate((NO_BREAK_NAME, "Case\u202f1", "\ufeffCase\u200b 1", "Case \u202e1\u2069"), 1):
            with self.subTest(pasted=ascii(pasted)):
                self.store.add_result(pasted, "evidence", {})
                self.assertEqual(len(self.store.list_results(pasted)), number + 1)
                self.assertEqual(self.store.add_custody_event(pasted, "acquired", "Alice", "disk")["project"], "Case 1")
        self.assertEqual(self.rows("SELECT DISTINCT project FROM results"), [("Case 1",)])
        self.assertEqual(self.store.verify_custody_chain("Case 1")["events"], 4)

    def test_pasted_name_works_on_every_page_of_a_new_project(self):
        self.assertEqual(self.use_every_page(NO_BREAK_NAME), {"Case 1"})

    def test_existing_project_with_such_a_name_stays_in_one_piece(self):
        # 0.3.0 and earlier saved results, and nothing else, under the name exactly as pasted.
        self.execute("INSERT INTO results(project, module, created_at, payload) VALUES (?, 'network', '', '{\"old\": true}')",
                     (NO_BREAK_NAME,))
        self.store.add_result("Case 1", "network", {"plain": True})
        self.assertEqual([record["result"] for record in self.store.list_results(NO_BREAK_NAME)], [{"old": True}])
        self.assertEqual(self.store.project_name(NO_BREAK_NAME), NO_BREAK_NAME)
        self.assertEqual(self.use_every_page(NO_BREAK_NAME), {NO_BREAK_NAME, "Case 1"})
        self.assertEqual(len(self.store.list_results(NO_BREAK_NAME)), 2)
        self.assertEqual([record["result"] for record in self.store.list_results("Case 1")], [{"plain": True}])
        self.assertEqual(self.store.list_custody_events("Case 1"), [])

    def test_names_without_a_plain_form_are_still_validated(self):
        for name in ("", "a\nb", "\u200b", "\u00a0", "a" * 101, None):
            for call in (self.store.project_name, self.store.list_results, self.store.list_tasks):
                if name is None and call == self.store.list_results:
                    continue  # None selects every project there.
                with self.subTest(name=name, call=call.__name__), self.assertRaises(ValueError):
                    call(name)
        for name in ("a\x85b", "a\ue000b"):
            with self.subTest(name=ascii(name)), self.assertRaisesRegex(ValueError, "printable"):
                self.store.add_custody_event(name, "note", "Alice", "disk")


class GraphSearchTests(StoreTestCase):
    def test_search_ignores_case_outside_ascii(self):
        names = ("Örebro kommun", "ACME AB", "100 % Åkeri_Öst", "Straße GmbH")
        self.store.ingest_intel("lab", {
            "seed": {"kind": "domain", "value": "example.com"}, "observations": [],
            "edges": [{"source": ["domain", "example.com"], "relation": "registrant", "target": ["organization", name],
                       "provenance": "rdap"} for name in names]})
        found = {}
        for text in ("Örebro kommun", "örebro kommun", "ÖREBRO", "acme ab", "% åkeri_ö", "STRASSE", "%", "_"):
            entity_id = self.store.intel_find("lab", text)
            found[text] = None if entity_id is None else self.store.intel_entity("lab", entity_id)["value"]
        self.assertEqual(found, {"Örebro kommun": names[0], "örebro kommun": names[0], "ÖREBRO": names[0],
                                 "acme ab": names[1], "% åkeri_ö": names[2], "STRASSE": names[3],
                                 "%": names[2], "_": names[2]})
        self.assertIsNone(self.store.intel_find("lab", "Växjö"))


class CollectDueCommandTests(StoreTestCase):
    def run_command(self):
        output, errors = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["cyberlab", "--intel-collect-due"]), \
                patch.object(storage, "data_directory", return_value=self.store.directory), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = command_line.main()
        return status, output.getvalue(), errors.getvalue()

    def test_damaged_or_locked_database_is_reported_without_a_traceback(self):
        self.assertEqual(self.run_command(), (0, "", ""))
        with patch.object(Store, "_connect", side_effect=sqlite3.OperationalError("database is locked")):
            status, _, errors = self.run_command()
        self.assertEqual((status, errors), (1, "Could not open the CyberLab data directory: database is locked\n"))
        self.store.path.write_bytes(b"this is not a database file" * 100)
        status, _, errors = self.run_command()
        self.assertEqual(status, 1)
        self.assertRegex(errors, r"\ACould not open the CyberLab data directory: .*not a database.*\n\Z")

    def test_failure_while_reading_the_watchlist_is_reported(self):
        with patch.object(Store, "list_intel_watches", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.run_command(), (1, "Could not read the watchlist: database is locked\n", ""))


class TestFileNameTests(StoreTestCase):
    def test_common_javascript_and_typescript_test_names_are_found(self):
        cases = {name: True for name in (
            "src/app.test.ts", "src/app.test.tsx", "src/app.test.js", "src/app.spec.js", "src/app.spec.jsx",
            "src/app.spec.ts", "src/App.Test.TSX", "src/app.test.mjs", "src/app.spec.cjs", "src/app.test.mts",
            "src/app.spec.cts", "src/__tests__/a.js", "src/test_a.py", "src/a_test.py", "src/a_test.go", "tests/a.ts")}
        cases.update({name: False for name in ("src/app.ts", "src/latest.js", "src/test.ts", "src/app.test.json",
                                               "src/app.testing.ts", "src/contest.spec", "src/a_test.txt")})
        for number, (name, expected) in enumerate(cases.items()):
            with self.subTest(name=name):
                project = self.root / f"project{number}"
                path = project / name
                path.parent.mkdir(parents=True)
                path.write_text("", encoding="utf-8")
                self.assertIs(development.inspect_project(str(project))["tests_found"], expected)


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class EvidenceExportUiTests(StoreTestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        super().setUp()
        self.window = ui.MainWindow(self.store)
        self.addCleanup(self.close_window)
        self.evidence = self.root / "evidence.md"
        self.evidence.write_bytes(b"original evidence")
        self.store.add_result("Local lab", "evidence", forensic_lab.acquire_evidence(str(self.evidence)))

    def close_window(self):
        self.window.close()
        self.window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def export(self, action, destination):
        with patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(destination), "")), \
                patch.object(ui.QMessageBox, "question", return_value=ui.QMessageBox.StandardButton.Yes), \
                patch.object(ui, "LOGGER"), patch.object(ui, "show_message") as message:
            action()
        return [call.args[1:] for call in message.call_args_list]

    def test_case_report_cannot_replace_evidence_of_the_case(self):
        self.window.lab_examiner.setText("Alice")
        self.assertEqual(self.export(self.window.generate_case_report, self.evidence),
                         [("Export failed", "An export cannot overwrite the analyzed source file")])
        self.assertEqual(self.evidence.read_bytes(), b"original evidence")
        self.assertEqual(self.export(self.window.generate_case_report, self.root / "report.md"), [])
        self.assertIn("# Case report", (self.root / "report.md").read_text(encoding="utf-8"))

    def test_result_export_cannot_replace_other_evidence_of_the_case(self):
        other = self.root / "other.bin"
        other.write_bytes(b"other evidence")
        self.store.add_result("Local lab", "evidence", forensic_lab.acquire_evidence(str(other)))
        record = next(item for item in self.store.list_results("Local lab") if item["result"]["source_path"] == str(other))
        for destination in (self.evidence, other):
            with self.subTest(destination=destination.name):
                before = destination.read_bytes()
                self.assertEqual(self.export(lambda: self.window.export_record(record), destination),
                                 [("Export failed", "An export cannot overwrite the analyzed source file")])
                self.assertEqual(destination.read_bytes(), before)
        self.assertEqual(self.export(lambda: self.window.export_record(record), self.root / "result.json"), [])
        with patch.object(self.store, "source_paths", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.export(lambda: self.window.export_record(record), self.evidence),
                             [("Export failed", "database is locked")])
            unsaved = {key: value for key, value in record.items() if key != "id"}
            self.assertEqual(self.export(lambda: self.window.export_record(unsaved), self.root / "unsaved.json"), [])
        self.assertTrue((self.root / "unsaved.json").is_file())

    def test_graph_export_cannot_replace_evidence_of_the_case(self):
        evidence = self.root / "graph.json"
        evidence.write_bytes(b"original evidence")
        self.store.add_result("Local lab", "evidence", forensic_lab.acquire_evidence(str(evidence)))
        self.store.ingest_intel("Local lab", ProjectNameTests.COLLECTION)
        self.window.intel_export_scope.setCurrentIndex(self.window.intel_export_scope.findData("project"))
        self.assertEqual(self.export(self.window.export_intel_graph, evidence),
                         [("Export failed", "An export cannot overwrite the analyzed source file")])
        self.assertEqual(evidence.read_bytes(), b"original evidence")
        self.assertEqual(self.export(self.window.export_intel_graph, self.root / "new.json"), [])
        self.assertTrue((self.root / "new.json").exists())


if __name__ == "__main__":
    unittest.main()
