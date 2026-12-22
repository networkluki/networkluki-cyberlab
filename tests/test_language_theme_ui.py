"""Offscreen checks for switching the interface language and the color theme."""

import importlib.util
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt" and os.environ["QT_QPA_PLATFORM"] == "offscreen":
    # On Windows, Qt's offscreen platform loads fonts only from QT_QPA_FONTDIR (or Qt's own
    # lib/fonts, which PySide6 does not ship). Without fonts every glyph is drawn as a box, so
    # text widths would not be the application's. Set before any QApplication exists.
    os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts"))
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    from PySide6.QtCore import QCoreApplication, QEvent
    from PySide6.QtGui import QFont, QFontInfo
    from PySide6.QtWidgets import QApplication, QPushButton
    from networkluki_cyberlab import i18n, themes, ui
    from networkluki_cyberlab.storage import Store


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class LanguageThemeGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        # Measure layouts as the application shows them: launch() always selects Fusion and
        # its font, while the test process would otherwise use the platform's default style.
        cls.previous_style, cls.previous_font = cls.app.style().name(), QFont(cls.app.font())
        ui.configure_application(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.app.setStyle(cls.previous_style)
        cls.app.setFont(cls.previous_font)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "data")
        self.windows = []
        self.window = self.open_window()

    def open_window(self):
        window = ui.MainWindow(self.store)
        window.show()
        self.app.processEvents()
        self.windows.append(window)
        return window

    def tearDown(self):
        for window in self.windows:
            if window.worker is not None:
                window.cancel_job()
                self.wait_idle(window)
            window.close()
            window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.windows = []
        i18n.set_language(i18n.DEFAULT_LANGUAGE)
        self.temp.cleanup()

    def wait_idle(self, window):
        deadline = time.monotonic() + 5
        while window.worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.assertIsNone(window.worker, "Worker did not finish")

    def visible_texts(self):
        """Every interface string the window has recorded, rendered as it is shown now."""
        texts = {}
        for key, (widget, attribute, _text) in self.window._texts.items():
            kind, _separator, index = attribute.partition(":")
            if kind == "item" and isinstance(widget, ui.QComboBox):
                value = widget.itemText(int(index))
            elif kind == "item":
                value = widget.item(int(index)).text()
            elif kind == "tab":
                value = widget.tabText(int(index))
            elif kind == "header":
                value = widget.horizontalHeaderItem(int(index)).text()
            else:
                value = getattr(widget, {"text": "text", "placeholder": "placeholderText", "tooltip": "toolTip",
                                         "accessible": "accessibleName", "prefix": "prefix",
                                         "plain": "toPlainText"}[kind])()
            texts[key] = value
        return texts

    def test_defaults_are_english_and_dark(self):
        self.assertEqual((self.window.language, self.window.theme), ("en", "dark"))
        self.assertEqual(self.window.language_choice.currentData(), "en")
        self.assertEqual(self.window.theme_choice.currentData(), "dark")
        self.assertEqual(self.window.styleSheet(), themes.stylesheet("dark"))
        self.assertEqual(tuple(self.window.navigation.item(row).text() for row in range(14)), ui.PAGE_NAMES)
        self.assertEqual(self.window.status.text(), "Ready")

    def test_swedish_translates_the_interface_and_keeps_names(self):
        self.window.set_language("sv")
        self.app.processEvents()
        self.assertEqual(i18n.language(), "sv")
        self.assertEqual(self.window.navigation.item(0).text(), "Översikt")
        self.assertEqual(self.window.navigation.item(ui.INTEL_PAGE).text(), "Infrastrukturanalys")
        self.assertEqual(self.window.status.text(), "Redo")
        self.assertEqual(self.window.cancel_button.text(), "Avbryt")
        self.assertEqual(self.window.lab_tabs.tabText(5), "Beviskedja && rapport")
        self.assertEqual(self.window.history.horizontalHeaderItem(0).text(), "Tid (UTC)")
        self.assertEqual(self.window.task_title.placeholderText(), "Vad behöver åtgärdas?")
        self.assertEqual(self.window.intel_depth.prefix(), "Djup ")
        self.assertEqual(self.window.theme_choice.itemText(1), "Ljust")
        self.assertEqual(self.window.language_choice.accessibleName(), "Gränssnittsspråk")
        self.assertEqual(self.window.intel_interval.currentText(), "Dagligen")
        self.assertEqual(self.window.task_category.currentText(), "Dagligt arbete")
        self.assertEqual(self.window.ai_budget.text(), "Fråga: 0 / 2 000 tecken · Underlag: 0 / 24 000 UTF-8-byte")
        # Names, data values and the required footer literals are never translated.
        self.assertEqual([self.window.language_choice.itemText(i) for i in range(2)], ["English", "Svenska"])
        self.assertEqual(self.window.footer_author.text(), "Skapat av Luki Hackwell")
        self.assertEqual(self.window.footer_powered.text(), "Powered by networkluki.com")
        self.assertEqual(self.window.project.text(), "Local lab")
        self.assertEqual(self.window.windowTitle(), f"NetworkLuki CyberLab · v{ui.__version__}")

    def test_every_recorded_interface_string_has_a_swedish_translation(self):
        missing = sorted({text.source for _widget, _attribute, text in self.window._texts.values()
                          if isinstance(text, i18n.Text) and text.source and text.source not in i18n.SWEDISH})
        self.assertEqual(missing, [])
        names = [*ui.PAGE_NAMES, *(title for title, _ in ui.WATCH_INTERVALS), *ui.MODULE_NAMES.values(),
                 *(title for _, title in ui.THEME_NAMES), *ui.TASK_CATEGORY_NAMES.values(),
                 *ui.TASK_STATUS_NAMES.values()]
        self.assertEqual([name for name in names if name not in i18n.SWEDISH], [])

    def test_switching_back_restores_every_english_string_exactly(self):
        english = self.visible_texts()
        self.window.set_language("sv")
        swedish = self.visible_texts()
        changed = sum(english[key] != swedish[key] for key in english)
        self.assertGreater(changed, 300)
        self.window.set_language("en")
        self.assertEqual(self.visible_texts(), english)
        self.assertEqual(self.window.store.get_preference("language"), "en")

    def test_dynamic_texts_follow_later_language_changes(self):
        self.store.add_task("Local lab", "Check backups", "server", "2000-01-01")
        self.window.refresh_tasks()
        self.window.tasks.selectRow(0)
        self.app.processEvents()
        self.window.navigation.setCurrentRow(ui.LAB_PAGE)
        self.window.set_language("sv")
        self.assertEqual(self.window.task_summary.text(), "Öppna: 1 · Klara: 0 · Försenade: 1")
        self.assertEqual(self.window.workspace_task_summary.text(),
                         "Projektuppgifter · Öppna: 1 · Klara: 0 · Försenade: 1")
        self.assertEqual(self.window.tasks.item(0, 1).text(), "Serverdrift")
        self.assertEqual(self.window.tasks.item(0, 3).text(), "Öppen")
        self.assertEqual(self.window.tasks.item(0, 0).text(), "Check backups")  # user data is untouched
        self.assertEqual(self.window.custody_status.text(), "Inga poster i beviskedjan ännu.")
        source = self.root / "evidence.bin"
        source.write_bytes(b"evidence")
        self.window.start_file("forensics", str(source))
        self.assertEqual(self.window.status.text(), "Arbetar…")
        self.wait_idle(self.window)
        self.assertEqual(self.window.status.text(), "Redo")
        self.assertEqual(self.window.result_summaries["forensics"].text(), "Klart · sparat i projektet Local lab.")
        self.assertEqual(self.window.history.item(0, 1).text(), "Filforensik")
        self.window.set_language("en")
        self.assertEqual(self.window.result_summaries["forensics"].text(), "Complete · saved to project Local lab.")
        self.assertEqual(self.window.history.item(0, 1).text(), "File forensics")
        self.assertEqual(self.window.status.text(), "Ready")
        # Stored results stay as recorded, whatever the interface language was.
        self.assertNotIn("Klart", str(self.store.list_results()))

    def test_messages_and_qt_dialog_buttons_use_the_selected_language(self):
        self.window.set_language("sv")
        shown = []

        def capture(dialog):
            shown.append((dialog.windowTitle(), dialog.text(), [b.text() for b in dialog.buttons()]))
            return 0

        with patch("networkluki_cyberlab.ui.QMessageBox.exec", capture):
            self.window.network_authorized.setChecked(False)
            self.window.start_network()
        self.assertEqual(shown[0][:2], ("Bekräfta mål", "Bekräfta att du är behörig att kontrollera den valda "
                                                        "IP-adressen och portarna."))
        if self.window._qt_translator is not None:  # Qt's own Swedish catalog is optional at run time
            self.assertEqual(shown[0][2], [QCoreApplication.translate("QPlatformTheme", "OK")])
            self.assertEqual(QCoreApplication.translate("QPlatformTheme", "&Yes"), "&Ja")
        self.window.set_language("en")
        self.assertIsNone(self.window._qt_translator)
        self.assertEqual(QCoreApplication.translate("QPlatformTheme", "&Yes"), "&Yes")

    def test_light_theme_restyles_window_graph_and_legend(self):
        self.store.ingest_intel("Local lab", {
            "seed": {"kind": "domain", "value": "example.com"},
            "observations": [{"kind": "domain", "value": "example.com", "provenance": "dns",
                              "payload": {"records": {"A": ["192.0.2.10"]}}}],
            "edges": [{"source": ["domain", "example.com"], "relation": "resolves_to",
                       "target": ["ip", "192.0.2.10"], "provenance": "dns"}],
            "coverage": [{"kind": "domain", "value": "example.com", "provenance": "dns", "direction": "out"}]})
        self.window.navigation.setCurrentRow(ui.INTEL_PAGE)
        self.app.processEvents()
        view = self.window.intel_view
        node = next(iter(view.nodes.values()))
        node.setPos(node.pos().x() + 35, node.pos().y() - 20)
        moved = {key: (item.pos().x(), item.pos().y()) for key, item in view.nodes.items()}
        self.window.set_theme("light")
        self.app.processEvents()
        light = themes.graph_colors("light")
        self.assertEqual(self.window.styleSheet(), themes.stylesheet("light"))
        self.assertEqual(view.backgroundBrush().color().name(), light["background"])
        self.assertEqual(node.brush().color().name(), light["kinds"][node.node["kind"]])
        self.assertIn(light["kinds"]["asn"], self.window.intel_legend["asn"].styleSheet())
        self.assertEqual({key: (item.pos().x(), item.pos().y()) for key, item in view.nodes.items()}, moved)
        self.window.set_language("sv")
        self.assertIn("först sedd", node.toolTip())
        self.assertEqual({key: (item.pos().x(), item.pos().y()) for key, item in view.nodes.items()}, moved)
        self.assertEqual(self.store.get_preference("theme"), "light")
        self.window.set_theme("dark")
        self.assertEqual(self.window.styleSheet(), themes.stylesheet("dark"))
        self.assertEqual(view.backgroundBrush().color().name(), themes.graph_colors("dark")["background"])

    def test_choices_are_restored_and_invalid_stored_values_fall_back(self):
        self.window.set_language("sv")
        self.window.set_theme("light")
        restored = self.open_window()
        self.assertEqual((restored.language, restored.theme), ("sv", "light"))
        self.assertEqual(restored.language_choice.currentData(), "sv")
        self.assertEqual(restored.theme_choice.currentData(), "light")
        self.assertEqual(restored.navigation.item(0).text(), "Översikt")
        self.assertEqual(restored.styleSheet(), themes.stylesheet("light"))
        self.store.set_preference("language", "de")
        self.store.set_preference("theme", "neon")
        fallback = self.open_window()
        self.assertEqual((fallback.language, fallback.theme), ("en", "dark"))
        self.assertEqual(fallback.navigation.item(0).text(), "Overview")
        with self.assertRaises(ValueError):
            fallback.set_language("de")
        with self.assertRaises(ValueError):
            fallback.set_theme("neon")

    def test_unsaved_preference_is_still_applied_and_reported(self):
        with patch.object(self.store, "set_preference", side_effect=OSError("disk full")), \
                self.assertLogs("networkluki_cyberlab.ui", "ERROR"):
            self.window.set_language("sv")
        self.assertEqual(self.window.navigation.item(0).text(), "Översikt")
        self.assertEqual(self.window.status.text(), "Inställningen används men kunde inte sparas")
        with patch.object(self.store, "get_preference", side_effect=OSError("locked")), \
                self.assertLogs("networkluki_cyberlab.ui", "ERROR"):
            unreadable = self.open_window()
        self.assertEqual((unreadable.language, unreadable.theme), ("en", "dark"))

    def test_header_and_sidebar_fit_the_minimum_window_in_both_languages(self):
        self.assertTrue(QFontInfo(self.app.font()).family(),
                        "Qt found no fonts, so text widths cannot be measured; with the offscreen "
                        "platform on Windows, set QT_QPA_FONTDIR to the Windows Fonts directory")
        for language in ("en", "sv"):
            with self.subTest(language=language):
                self.window.set_language(language)
                target = self.window.minimumSize()
                self.window.resize(target)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    self.app.processEvents()
                    if self.window.size() == target and self.window.navigation.viewport().height() > 0:
                        break
                    time.sleep(0.01)
                header = self.window.status.parentWidget()
                sidebar = self.window.navigation.parentWidget()
                layout = header.layout()
                parts = [f"{type(item.widget()).__name__ if item.widget() else 'stretch'}="
                         f"{item.minimumSize().width()}" for item in map(layout.itemAt, range(layout.count()))]
                self.assertLessEqual(sidebar.width() + header.minimumSizeHint().width(), target.width(),
                                     f"style={self.app.style().name()} font={QFontInfo(self.app.font()).family()} "
                                     f"sidebar={sidebar.width()} header items: {' '.join(parts)}")
                navigation = self.window.navigation
                needed = sum(navigation.sizeHintForRow(row) for row in range(navigation.count()))
                self.assertLessEqual(needed, navigation.viewport().height())
                self.assertEqual(navigation.horizontalScrollBar().maximum(), 0)
                self.assertEqual(navigation.verticalScrollBar().maximum(), 0)

    def test_language_change_keeps_buttons_found_by_their_english_text_in_english_mode(self):
        self.window.set_language("sv")
        self.window.set_language("en")
        buttons = [b.text() for b in self.window.pages.widget(0).findChildren(QPushButton)]
        self.assertEqual(buttons.count("Open tool"), 6)
        self.assertEqual(buttons.count("Open workspace"), 3)


if __name__ == "__main__":
    unittest.main()
