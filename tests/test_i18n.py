"""Language catalog, lazy translation and theme checks that do not need a display."""

import ast
from pathlib import Path
import re
import unittest

from networkluki_cyberlab import i18n, themes

UI_SOURCE = Path(__file__).resolve().parents[1] / "networkluki_cyberlab" / "ui.py"
# Calls whose literal arguments are English interface text, by argument position.
TRANSLATED_ARGUMENTS = {"tr": (0,), "Text": (0,), "_set_text": (1,), "_set_status": (0,), "show_message": (1, 2)}


def _literals(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.IfExp):
        return _literals(node.body) + _literals(node.orelse)
    return [node]


def _translated_arguments() -> list[ast.AST]:
    arguments = []
    for node in ast.walk(ast.parse(UI_SOURCE.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        for position in TRANSLATED_ARGUMENTS.get(name, ()):
            if position < len(node.args):
                arguments.extend(_literals(node.args[position]))
    return arguments


def _luminance(color: str) -> float:
    channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(foreground: str, background: str) -> float:
    light, dark = sorted((_luminance(foreground), _luminance(background)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


class TranslationTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language(i18n.DEFAULT_LANGUAGE)

    def test_english_is_the_source_and_swedish_falls_back_to_it(self):
        self.assertEqual(i18n.tr("Overview"), "Overview")
        i18n.set_language("sv")
        self.assertEqual(i18n.tr("Overview"), "Översikt")
        self.assertEqual(i18n.tr("Not in the catalog"), "Not in the catalog")
        self.assertEqual(i18n.tr('Paste JSON, for example {"service": "apache"}'),
                         'Klistra in JSON, till exempel {"service": "apache"}')
        self.assertEqual(i18n.tr("Results: {count} · {project}", count=3, project="Lab"), "Resultat: 3 · Lab")

    def test_unsupported_language_is_rejected_and_state_is_kept(self):
        i18n.set_language("sv")
        for code in ("", "de", "SV", "sv ", None):
            with self.assertRaises(ValueError):
                i18n.set_language(code)
        self.assertEqual(i18n.language(), "sv")

    def test_lazy_text_and_numbers_follow_the_current_language(self):
        message = i18n.Text("Open: {open} · Done: {done} · Overdue: {overdue}",
                            open=i18n.Number(1234), done=i18n.Number(0), overdue=i18n.Text("none"))
        self.assertEqual(str(message), "Open: 1,234 · Done: 0 · Overdue: none")
        i18n.set_language("sv")
        self.assertEqual(str(message), "Öppna: 1 234 · Klara: 0 · Försenade: ingen")
        self.assertEqual(str(i18n.Lazy(lambda: i18n.tr("Ready"))), "Redo")

    def test_catalog_entries_keep_fields_and_edge_whitespace(self):
        for source, swedish in i18n.SWEDISH.items():
            with self.subTest(source=source):
                self.assertTrue(swedish.strip())
                self.assertEqual(i18n.fields(source), i18n.fields(swedish))
                self.assertEqual(source[:1].isspace(), swedish[:1].isspace())
                self.assertEqual(source[-1:].isspace(), swedish[-1:].isspace())
                self.assertEqual(source.count("&&"), swedish.count("&&"))

    def test_every_translated_literal_in_the_interface_has_a_swedish_entry(self):
        missing, dynamic = [], []
        for node in _translated_arguments():
            if isinstance(node, ast.JoinedStr):
                dynamic.append(ast.unparse(node))  # f-strings cannot be looked up; use named fields
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value \
                    and node.value not in i18n.SWEDISH:
                missing.append(node.value)
        self.assertEqual(dynamic, [])
        self.assertEqual(missing, [])

    def test_language_list_uses_endonyms(self):
        self.assertEqual(i18n.LANGUAGE_CODES, ("en", "sv"))
        self.assertEqual(dict(i18n.LANGUAGES), {"en": "English", "sv": "Svenska"})
        for _code, name in i18n.LANGUAGES:
            self.assertNotIn(name, i18n.SWEDISH)


class ThemeTests(unittest.TestCase):
    def test_both_themes_render_complete_style_sheets(self):
        for theme in themes.THEMES:
            sheet = themes.stylesheet(theme)
            self.assertIsNone(re.search(r"\{\w+\}", sheet), theme)  # every color token was filled in
            self.assertEqual(set(themes._STYLE_COLORS[theme]), set(themes._STYLE_COLORS["dark"]))
            colors = themes.graph_colors(theme)
            self.assertEqual(set(colors), set(themes.graph_colors("dark")))
            self.assertEqual(set(colors["kinds"]), set(themes.graph_colors("dark")["kinds"]))
        self.assertNotEqual(themes.stylesheet("dark"), themes.stylesheet("light"))
        for theme in ("", "Dark", "system", None):
            with self.assertRaises(ValueError):
                themes.stylesheet(theme)

    def test_light_theme_text_meets_wcag_aa_contrast(self):
        colors = themes._STYLE_COLORS["light"]
        graph = themes.graph_colors("light")
        pairs = [("text", "background"), ("text", "card"), ("muted", "background"), ("muted", "card"),
                 ("accent", "background"), ("heading", "background"), ("section", "background"),
                 ("stat", "card"), ("status_text", "status"), ("footer", "background"), ("nav_text", "sidebar"),
                 ("nav_selected_text", "nav_selected"), ("button_text", "button"), ("button_text", "button_hover"),
                 ("primary_text", "primary"), ("primary_text", "primary_hover"), ("popup_text", "popup"),
                 ("header_text", "header"), ("tooltip_text", "tooltip"), ("text", "table"),
                 ("text", "table_alternate"), ("text", "input")]
        for foreground, background in pairs:
            with self.subTest(foreground=foreground, background=background):
                self.assertGreaterEqual(_contrast(colors[foreground], colors[background]), 4.5)
        # Selected rows and text use the platform's white highlighted text.
        self.assertGreaterEqual(_contrast("#ffffff", colors["selection"]), 4.5)
        self.assertGreaterEqual(_contrast("#ffffff", colors["table_selection"]), 4.5)
        for kind, color in graph["kinds"].items():  # legend labels are text
            with self.subTest(kind=kind):
                self.assertGreaterEqual(_contrast(color, colors["background"]), 4.5)
        self.assertGreaterEqual(_contrast(graph["caption"], graph["background"]), 4.5)


if __name__ == "__main__":
    unittest.main()
