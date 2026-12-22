"""Offscreen checks of layout at the minimum window, contrast, keyboard access and names for assistive technology."""

import importlib.util
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt" and os.environ["QT_QPA_PLATFORM"] == "offscreen":
    # Without this, Qt's offscreen platform finds no fonts on Windows; see test_language_theme_ui.py.
    os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts"))
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
    from PySide6.QtGui import QAccessible, QFont, QFontInfo, QHelpEvent, QPalette, QTextDocumentFragment
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import (QAbstractButton, QAbstractSpinBox, QApplication, QComboBox, QGraphicsView, QLineEdit,
                                   QListWidget, QPlainTextEdit, QScrollArea, QTabBar, QTableWidget, QTabWidget,
                                   QToolTip)
    from networkluki_cyberlab import i18n, themes, ui
    from networkluki_cyberlab.storage import Store

PROJECT = "Local lab"


def contrast(first, second):
    """WCAG 2 contrast ratio of two #rrggbb colors."""
    def luminance(color):
        channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
        channels = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
        return sum(weight * value for weight, value in zip((0.2126, 0.7152, 0.0722), channels))

    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def over(color, background):
    """The color that is seen when a possibly translucent QColor is drawn on an opaque #rrggbb background."""
    alpha = color.alphaF()
    channels = (round(alpha * part + (1 - alpha) * int(background[index:index + 2], 16))
                for part, index in zip((color.red(), color.green(), color.blue()), (1, 3, 5)))
    return "#" + "".join(f"{channel:02x}" for channel in channels)


@unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
class AccessibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        # Measure what the application shows: launch() always selects Fusion and its font.
        cls.previous_style, cls.previous_font = cls.app.style().name(), QFont(cls.app.font())
        ui.configure_application(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.app.setStyle(cls.previous_style)
        cls.app.setFont(cls.previous_font)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "data")
        self.window = ui.MainWindow(self.store)
        self.window.show()
        self.app.processEvents()

    def tearDown(self):
        self.window.close()
        self.window.deleteLater()
        self.app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.window = None
        i18n.set_language(i18n.DEFAULT_LANGUAGE)
        self.temp.cleanup()

    def use_minimum_size(self):
        self.assertTrue(QFontInfo(self.app.font()).family(),
                        "Qt found no fonts, so text widths cannot be measured; with the offscreen "
                        "platform on Windows, set QT_QPA_FONTDIR to the Windows Fonts directory")
        target = self.window.minimumSize()
        self.window.resize(target)
        deadline = time.monotonic() + 5
        while self.window.size() != target and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.app.processEvents()
        self.assertEqual(self.window.size(), target)

    def test_every_page_and_tab_fits_the_minimum_window(self):
        window = self.window
        self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop", note="sealed")
        window.refresh_history()
        for theme in themes.THEMES:
            for language in i18n.LANGUAGE_CODES:
                window.set_theme(theme)
                window.set_language(language)
                self.use_minimum_size()
                for index, name in enumerate(ui.PAGE_NAMES):
                    window.navigation.setCurrentRow(index)
                    area = window.pages.widget(index)
                    # A tab takes part in the width of its page only after it has been shown once.
                    for tabs in area.findChildren(QTabWidget):
                        for tab in range(tabs.count()):
                            tabs.setCurrentIndex(tab)
                            self.app.processEvents()
                    self.app.processEvents()
                    needed, available = area.widget().minimumSizeHint().width(), area.viewport().width()
                    self.assertLessEqual(needed, available,
                                         f"{name}, {language}, {theme}, font {QFontInfo(self.app.font()).family()}")
                    self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        # Should a font or a translation ever be wider, the hidden part can be scrolled to.
        for index in range(window.pages.count()):
            self.assertEqual(window.pages.widget(index).horizontalScrollBarPolicy(),
                             Qt.ScrollBarPolicy.ScrollBarAsNeeded)

    def status_tooltip(self):
        """The text the status label shows when the pointer rests on it, or None."""
        position = QPoint(5, 5)
        with patch.object(QToolTip, "showText") as show:
            self.app.sendEvent(self.window.status, QHelpEvent(QEvent.Type.ToolTip, position,
                                                              self.window.status.mapToGlobal(position)))
        return show.call_args.args[1] if show.called else None

    def test_long_status_is_elided_and_complete_in_tooltip_and_accessible_name(self):
        window, status = self.window, self.window.status
        messages = ("Setting applied but not saved", "Automatic collection: {problem}")
        for language in i18n.LANGUAGE_CODES:
            window.set_language(language)
            self.use_minimum_size()
            for message in messages:
                window._set_status(message, problem="<b>collector</b> failed & could not reach any selected source")
                self.app.processEvents()
                full = status.text()
                self.assertNotIn("…", full)
                self.assertEqual(QAccessible.queryAccessibleInterface(status).text(QAccessible.Text.Name), full)
                if status.width() >= status.sizeHint().width():
                    self.assertIsNone(self.status_tooltip())
                    continue
                tooltip = self.status_tooltip()
                self.assertIsNotNone(tooltip, f"cut off without a tooltip: {full}")
                self.assertEqual(QTextDocumentFragment.fromHtml(tooltip).toPlainText(), full)
                self.assertTrue(status.shown_text().endswith("…"), status.shown_text())
                self.assertLessEqual(status.fontMetrics().horizontalAdvance(status.shown_text()),
                                     status.contentsRect().width())
                self.assertFalse(status.grab().isNull())
            self.assertTrue(status.shown_text().endswith("…"))  # the last message cannot fit in any font
        window.resize(2400, 700)
        self.app.processEvents()
        self.assertEqual(status.shown_text(), status.text())
        self.assertIsNone(self.status_tooltip())

    def test_text_placeholders_and_graph_lines_have_enough_contrast(self):
        text_pairs = [(text, surface) for text in ("text", "muted") for surface in ("background", "card", "input")]
        text_pairs += [("text", "table"), ("text", "table_alternate"), ("accent", "background"), ("accent", "sidebar"),
                       ("stat", "card"), ("status_text", "status"), ("footer", "sidebar"), ("footer", "background"),
                       ("nav_text", "sidebar"), ("nav_text", "nav_hover"), ("nav_selected_text", "nav_selected"),
                       ("popup_text", "popup"), ("button_text", "button"), ("button_text", "button_hover"),
                       ("button_text", "button_pressed"), ("primary_text", "primary"),
                       ("primary_text", "primary_hover"), ("header_text", "header"), ("tooltip_text", "tooltip")]
        for theme in themes.THEMES:
            colors, graph = themes._STYLE_COLORS[theme], themes.graph_colors(theme)
            for text, surface in text_pairs:
                with self.subTest(theme=theme, text=text, surface=surface):
                    self.assertGreaterEqual(contrast(colors[text], colors[surface]), 4.5)
            with self.subTest(theme=theme, graph="caption"):
                self.assertGreaterEqual(contrast(graph["caption"], graph["background"]), 4.5)
            shapes = {"edge": graph["edge"], "edge_ended": graph["edge_ended"], "unknown": graph["unknown"],
                      "focus_outline": graph["focus_outline"], **graph["kinds"]}
            for name, color in shapes.items():
                with self.subTest(theme=theme, graph=name):
                    self.assertGreaterEqual(contrast(color, graph["background"]), 3)
            # The colors Qt really uses for placeholders, which a style sheet can leave at half strength.
            self.window.set_theme(theme)
            fields = [field for kind in (QLineEdit, QPlainTextEdit) for field in self.window.findChildren(kind)
                      if field.placeholderText()]
            self.assertGreater(len(fields), 20)
            for field in fields:
                field.ensurePolished()
                shown = over(field.palette().color(QPalette.ColorRole.PlaceholderText), colors["input"])
                self.assertGreaterEqual(contrast(shown, colors["input"]), 4.5, field.placeholderText())

    def test_every_focusable_control_has_a_translated_accessible_name(self):
        kinds = (QLineEdit, QPlainTextEdit, QTableWidget, QListWidget, QGraphicsView, QComboBox, QAbstractSpinBox,
                 QAbstractButton, QTabWidget, QScrollArea)
        controls = [control for kind in kinds for control in self.window.findChildren(kind)
                    if control.focusPolicy() != Qt.FocusPolicy.NoFocus and not control.objectName().startswith("qt_")
                    and not isinstance(control.parent(), QTabBar)]  # Qt's own scroll buttons, which it names itself
        self.assertGreater(len(controls), 80)

        def names():
            return [QAccessible.queryAccessibleInterface(control).text(QAccessible.Text.Name) for control in controls]

        english = names()
        self.assertEqual([type(control).__name__ for control, name in zip(controls, english) if not name.strip()], [])
        # A name that is set for assistive technology is recorded, so it follows the language.
        recorded = {id(widget) for widget, attribute, _text in self.window._texts.values() if attribute == "accessible"}
        self.assertEqual([control.accessibleName() for control in controls
                          if control.accessibleName() and id(control) not in recorded], [])
        window = self.window
        for language, expected in (("en", ("Pages", "Results: File forensics", "Selected result")),
                                   ("sv", ("Sidor", "Resultat: Filforensik", "Valt resultat"))):
            window.set_language(language)
            self.assertEqual(tuple(widget.accessibleName() for widget in (
                window.navigation, window.result_views["forensics"], window.history_preview)), expected)
        window.set_language("en")
        self.assertEqual(names(), english)

    def test_graph_search_shows_the_details_of_the_found_entity(self):
        self.store.ingest_intel(PROJECT, {
            "module": "intel", "seed": {"kind": "domain", "value": "example.com"}, "sources": ["dns"],
            "edges": [{"source": ["domain", "example.com"], "relation": "resolves_to", "target": ["ip", "192.0.2.10"],
                       "provenance": "dns"}],
            "observations": [{"kind": "domain", "value": "example.com", "provenance": "dns",
                              "payload": {"records": {"A": ["192.0.2.10"]}}}],
            "coverage": [{"kind": "domain", "value": "example.com", "provenance": "dns", "direction": "out"}],
            "errors": [], "stats": {}, "limitations": []})
        window = self.window
        window.navigation.setCurrentRow(ui.INTEL_PAGE)
        self.app.processEvents()
        for value in ("192.0.2.10", "example.com"):
            window.intel_search.setText(value)
            QTest.keyClick(window.intel_search, Qt.Key.Key_Return)
            self.app.processEvents()
            self.assertIn(value, window.intel_details.toPlainText().splitlines()[0])
            self.assertEqual([item.node["value"] for item in window.intel_view.scene().selectedItems()], [value])

    def test_tab_moves_on_from_text_fields_and_tables(self):
        window = self.window
        for number in range(3):
            self.store.add_result(PROJECT, "web", {"status": number})
            self.store.add_task(PROJECT, f"Task {number}")
            self.store.add_custody_event(PROJECT, "note", "Analyst", "Laptop")
        window.refresh_history()
        window.activateWindow()
        pages = [(9, None, 0, window.ai_question), (9, None, 0, window.ai_evidence), (5, None, 0, window.history),
                 (6, None, 0, window.tasks), (ui.LAB_PAGE, window.lab_tabs, 5, window.custody_table)]
        for name in ("json_input", "diff_before", "diff_after"):
            field = getattr(window, name)
            tabs = next(item for item in window.findChildren(QTabWidget) if item.isAncestorOf(field))
            tab = next(index for index in range(tabs.count()) if tabs.widget(index).isAncestorOf(field))
            pages.append((ui.PAGE_NAMES.index("Utilities"), tabs, tab, field))
        window.ai_consent.setChecked(True)
        for page, tabs, tab, widget in pages:
            window.navigation.setCurrentRow(page)
            if tabs is not None:
                tabs.setCurrentIndex(tab)
            self.app.processEvents()
            for key in (Qt.Key.Key_Tab, Qt.Key.Key_Backtab):
                widget.setFocus()
                self.assertIs(window.focusWidget(), widget)
                QTest.keyClick(widget, key)
                self.assertIsNot(window.focusWidget(), widget, widget.accessibleName())
            if isinstance(widget, QPlainTextEdit):
                self.assertEqual(widget.toPlainText(), "")
            else:  # the arrow keys still move between records
                widget.setCurrentCell(0, 0)
                QTest.keyClick(widget, Qt.Key.Key_Down)
                self.assertEqual(widget.currentRow(), 1)
        self.assertTrue(window.ai_consent.isChecked())  # an inserted tab used to withdraw it

    def test_no_button_loses_an_ampersand_or_gets_an_accidental_shortcut(self):
        for language in i18n.LANGUAGE_CODES:
            self.window.set_language(language)
            for button in self.window.findChildren(QAbstractButton):
                self.assertTrue(button.shortcut().isEmpty(), button.text())
                self.assertNotIn("&", button.text().replace("&&", ""))
        self.window.set_language("en")
        self.assertIn("Validate and format JSON",
                      [button.text() for button in self.window.findChildren(QAbstractButton)])


if __name__ == "__main__":
    unittest.main()
