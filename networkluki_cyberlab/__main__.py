"""Desktop entry point and isolated packaged-runtime smoke check."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from . import __version__


def smoke_test(report_path: Path) -> int:
    """Exercise Qt, file analysis, SQLite and export in temporary storage."""
    from PySide6.QtCore import QCoreApplication, QEvent, qVersion
    from PySide6.QtWidgets import QApplication
    from .forensics import analyze_file
    from .code_review import review_python
    from .utilities import compare_text, format_json
    from .storage import Store
    from .ui import MainWindow
    from .operations import collect_system_snapshot
    from .development import inspect_project, inspect_source
    from .forensic_lab import acquire_evidence, analyze_memory_image, case_report, verify_evidence
    from .intel import pivots
    from . import dnssec, themes
    from .ui import PAGE_NAMES

    report = {"ok": False, "version": __version__}
    app = QApplication.instance() or QApplication([])
    window = None
    try:
        with tempfile.TemporaryDirectory(prefix="cyberlab-smoke-") as temporary:
            root = Path(temporary).resolve()
            store = Store(root / "data")
            window = MainWindow(store)
            window.show()
            app.processEvents()
            if window.pages.count() != len(PAGE_NAMES) or window.worker is not None:
                raise RuntimeError("Unexpected initial desktop state")
            if window.footer_author.text() != "Skapat av Luki Hackwell":
                raise RuntimeError("Author footer mismatch")
            if window.footer_powered.text() != "Powered by networkluki.com":
                raise RuntimeError("Powered-by footer mismatch")
            if window.footer_powered.geometry().left() <= window.footer_author.geometry().right():
                raise RuntimeError("Footer alignment mismatch")
            # The Swedish interface, Qt's bundled Swedish catalog and the stored choice must
            # all be present in the packaged runtime; the footer never changes language.
            window.set_language("sv")
            window.set_theme("light")
            app.processEvents()
            if window.navigation.item(0).text() != "Översikt" or window.status.text() != "Redo":
                raise RuntimeError("Swedish interface text missing")
            if QCoreApplication.translate("QPlatformTheme", "&Yes") != "&Ja":
                raise RuntimeError("Bundled Qt Swedish translation missing")
            if (window.footer_author.text(), window.footer_powered.text()) != (
                    "Skapat av Luki Hackwell", "Powered by networkluki.com"):
                raise RuntimeError("Footer changed with the interface language")
            if window.styleSheet() != themes.stylesheet("light") \
                    or (store.get_preference("language"), store.get_preference("theme")) != ("sv", "light"):
                raise RuntimeError("Theme or stored interface preference failed")
            window.set_language("en")
            window.set_theme("dark")
            if window.navigation.item(0).text() != "Overview" or window.styleSheet() != themes.stylesheet("dark") \
                    or QCoreApplication.translate("QPlatformTheme", "&Yes") != "&Yes":
                raise RuntimeError("Returning to English and the dark theme failed")
            source = root / "evidence.bin"
            source.write_bytes(b"CyberLab packaged smoke test\n")
            result = analyze_file(str(source))
            if result["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
                raise RuntimeError("Packaged hashing mismatch")
            record_id = store.add_result("Packaging verification", "forensics", result)
            store.export_result(store.list_results()[0], root / "report.json")
            if not json.loads((root / "report.json").read_text(encoding="utf-8"))["record"]["result"]["sha256"]:
                raise RuntimeError("Packaged export failed")
            task_id = store.add_task("Packaging verification", "Review evidence", source_record_id=record_id)
            store.set_task_status("Packaging verification", task_id, "done")
            if store.task_counts("Packaging verification")["done"] != 1:
                raise RuntimeError("Packaged task storage failed")
            snapshot = collect_system_snapshot()
            if snapshot.get("schema_version") != 1:
                raise RuntimeError("Packaged system snapshot failed")
            script = root / "sample.py"
            script.write_text("print('packaging verification')\n", encoding="utf-8")
            inspect_project(str(root))
            inspect_source(str(script))
            review_source = root / "review.py"
            review_source.write_text("value = eval(user_input)\n", encoding="utf-8")
            review = review_python(str(review_source))
            if not review["findings"] or review["findings"][0]["status"] != "review_required":
                raise RuntimeError("Packaged code review failed")
            if json.loads(format_json('{"ready":true}')["formatted"]) != {"ready": True}:
                raise RuntimeError("Packaged JSON formatting failed")
            if not compare_text("before\n", "after\n")["changed"]:
                raise RuntimeError("Packaged text comparison failed")
            baseline = acquire_evidence(str(source))
            if verify_evidence(str(source), baseline["sha256"])["outcome"] != "match":
                raise RuntimeError("Packaged evidence verification failed")
            lab_id = store.add_result("Packaging verification", "evidence", baseline)
            store.add_custody_event("Packaging verification", "acquired", "smoke test", str(source),
                                    baseline["sha256"], "baseline", lab_id)
            chain = store.verify_custody_chain("Packaging verification")
            if not chain["valid"] or chain["events"] != 1:
                raise RuntimeError("Packaged custody chain failed")
            if chain["head_hash"] not in case_report("Packaging verification", "smoke test",
                                                     store.list_results("Packaging verification"),
                                                     store.list_custody_events("Packaging verification"), chain):
                raise RuntimeError("Packaged case report failed")
            memory = root / "memory.raw"  # the border of UTF-16 text is judged with codecs that the bundle must contain
            memory.write_bytes(b"\0\0" + "\u5730\u574010.20.30.40".encode("utf-16-le") + b"\0\0")
            found = analyze_memory_image(str(memory))["indicators"]["ipv4"]["items"]
            if [item["value"] for item in found] != ["10.20.30.40"]:
                raise RuntimeError("Packaged memory image scan failed")
            for addresses in (["192.0.2.10"], ["192.0.2.20"]):  # offline: no source is contacted
                store.ingest_intel("Packaging verification", {
                    "seed": {"kind": "domain", "value": "example.com"},
                    "observations": [{"kind": "domain", "value": "example.com", "provenance": "dns",
                                      "payload": {"records": {"A": addresses}}}],
                    "edges": [{"source": ["domain", name], "relation": "resolves_to", "target": ["ip", addresses[0]],
                               "provenance": "dns"} for name in ("example.com", "example.net")],
                    "coverage": [{"kind": "domain", "value": "example.com", "provenance": "dns", "direction": "out"}]})
            graph = store.intel_graph("Packaging verification")
            if not any(edge["ended_at"] for edge in graph["edges"]) or not pivots(graph) \
                    or len(store.intel_changes("Packaging verification")) < 2:
                raise RuntimeError("Packaged infrastructure graph failed")
            # RFC 8032 test 1 and a rejected forgery exercise the bundled pure-Python verifier.
            vector_key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            vector_sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                       "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
            if not dnssec.ed25519_verify(vector_key, vector_sig, b"") or dnssec.ed25519_verify(vector_key, vector_sig, b"x"):
                raise RuntimeError("Packaged DNSSEC verification failed")
            window.close()
            window.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            window = None
            report.update({"ok": True, "qt_version": qVersion(), "platform": app.platformName(),
                           "checks": ["desktop", "footer", "hashing", "sqlite", "json_export",
                                      "tasks", "system_snapshot", "development", "code_review",
                                      "json_formatting", "text_comparison", "evidence_integrity",
                                      "custody_chain", "case_report", "memory_scan", "intel_graph_history", "dnssec_crypto",
                                      "interface_language", "theme"],
                           "ollama_inference_tested": False})
    except Exception as exc:
        report["error"] = str(exc)
    finally:
        if window is not None:
            window.close()
            window.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    # Never overwrite a user's report or follow a final-component symlink.
    descriptor = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return 0 if report["ok"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="NetworkLuki CyberLab desktop workbench")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument("--smoke-test", type=Path, metavar="NEW_REPORT_JSON",
                        help="Run isolated runtime checks and write a new JSON report")
    commands.add_argument("--collect-snapshot", type=Path, metavar="NEW_REPORT_JSON",
                          help="Write a read-only system snapshot without starting the GUI")
    commands.add_argument("--intel-collect-due", action="store_true",
                          help="Collect due infrastructure-intel watchlist items without starting the GUI")
    args = parser.parse_args()
    if args.smoke_test is not None:
        return smoke_test(args.smoke_test)
    if args.intel_collect_due:
        import sqlite3
        from .intel import collect_due
        from .storage import Store
        try:
            store = Store()
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"Could not open the CyberLab data directory: {exc}", file=sys.stderr)
            return 1
        try:
            failures = collect_due(store, log=lambda line: print(line, flush=True))
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"Infrastructure-intel collection stopped: {exc}", file=sys.stderr)
            return 1
        return 1 if failures else 0
    if args.collect_snapshot is not None:
        from .operations import collect_system_snapshot
        try:
            encoded = (json.dumps(collect_system_snapshot(), indent=2, allow_nan=False) + "\n").encode("utf-8")
            descriptor = os.open(args.collect_snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Snapshot failed: {exc}", file=sys.stderr)
            return 1
        print(f"Snapshot written: {args.collect_snapshot}")
        return 0
    from .ui import launch
    return launch()

if __name__ == "__main__":
    raise SystemExit(main())
