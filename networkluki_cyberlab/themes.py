"""Dark and light color themes for the desktop interface."""

from __future__ import annotations

THEMES = ("dark", "light")
DEFAULT_THEME = "dark"

_TEMPLATE = """
QWidget {{ background: {background}; color: {text}; font-size: 13px; }}
QMainWindow {{ background: {background}; }}
QFrame#sidebar {{ background: {sidebar}; border-right: 1px solid {divider}; }}
QFrame#sidebar QLabel {{ background: transparent; }}
QFrame#header {{ border-bottom: 1px solid {divider}; }}
QFrame#card {{ background: {card}; border: 1px solid {card_border}; border-radius: 12px; }}
QFrame#card QLabel, QFrame#card QCheckBox {{ background: transparent; }}
QLabel#wordmark {{ font-size: 19px; font-weight: 700; color: {heading}; }}
QLabel#logo {{ background: {logo}; color: {logo_text}; border: 1px solid {logo_border};
              border-radius: 12px; font-size: 21px; font-weight: 700; }}
QLabel#muted {{ color: {muted}; }}
QLabel#eyebrow {{ color: {accent}; font-size: 11px; font-weight: 700; }}
QLabel#title {{ font-size: 28px; font-weight: 700; color: {heading}; }}
QLabel#section {{ font-size: 16px; font-weight: 600; color: {section}; }}
QLabel#stat {{ font-size: 34px; font-weight: 700; color: {stat}; }}
QLabel#status {{ color: {status_text}; background: {status}; border-radius: 8px; padding: 7px 12px; }}
QLabel#footer {{ color: {footer}; font-size: 11px; }}
QListWidget#navigation {{ background: transparent; border: none; outline: none; }}
QListWidget#navigation::item {{ padding: 5px 12px; margin: 1px 0; border-radius: 7px;
                              color: {nav_text}; }}
QListWidget#navigation::item:selected {{ background: {nav_selected}; color: {nav_selected_text}; }}
QListWidget#navigation::item:hover {{ background: {nav_hover}; }}
QLineEdit, QPlainTextEdit, QComboBox {{ background: {input}; border: 1px solid {input_border};
                          border-radius: 7px; padding: 9px; selection-background-color: {selection}; }}
QLineEdit, QPlainTextEdit {{ placeholder-text-color: {muted}; }}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{ border: 1px solid {focus}; }}
QComboBox QAbstractItemView {{ background: {popup}; color: {popup_text}; selection-background-color: {selection}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QLineEdit:disabled {{ color: {input_disabled_text}; placeholder-text-color: {input_disabled_text}; }}
QPushButton {{ background: {button}; border: 1px solid {button_border}; border-radius: 7px;
              padding: 10px 15px; color: {button_text}; font-weight: 600; }}
QPushButton:hover {{ background: {button_hover}; border-color: {button_hover_border}; }}
QPushButton:pressed {{ background: {button_pressed}; }}
QPushButton#primary {{ background: {primary}; border-color: {primary}; color: {primary_text}; }}
QPushButton#primary:hover {{ background: {primary_hover}; border-color: {primary_hover}; }}
QPushButton:disabled, QPushButton#primary:disabled {{ background: {button_disabled};
                                                  border-color: {button_disabled_border}; color: {button_disabled_text}; }}
QCheckBox {{ spacing: 9px; padding: 6px 0; }}
QCheckBox::indicator {{ width: 17px; height: 17px; border: 1px solid {check_border};
                      background: {check}; border-radius: 4px; }}
QCheckBox::indicator:checked {{ background: {check_checked}; border: 3px solid {check_checked_border}; }}
QTableWidget {{ background: {table}; alternate-background-color: {table_alternate};
               border: 1px solid {table_border}; border-radius: 7px;
               gridline-color: {grid}; selection-background-color: {table_selection}; }}
QHeaderView::section {{ background: {header}; color: {header_text}; border: none;
                       border-bottom: 1px solid {header_border}; padding: 9px; text-align: left; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: {scrollbar}; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {scrollbar_handle}; border-radius: 4px; min-height: 25px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QSplitter::handle {{ background: {splitter}; height: 2px; }}
QToolTip {{ color: {tooltip_text}; background: {tooltip}; border: 1px solid {tooltip_border}; }}
"""

_STYLE_COLORS = {
    "dark": {
        "background": "#0b1220", "text": "#dae5f2", "sidebar": "#101b2b", "divider": "#203148",
        "card": "#111e30", "card_border": "#263a52", "heading": "#f1f7ff",
        "logo": "#173f48", "logo_text": "#64e1cf", "logo_border": "#2d756e",
        "muted": "#93a8bf", "accent": "#65dcca", "section": "#eef5fd", "stat": "#63decb",
        "status_text": "#71dfca", "status": "#14332f", "footer": "#8398b0",
        "nav_text": "#a8bbcf", "nav_selected": "#173849", "nav_selected_text": "#87f2de", "nav_hover": "#192b40",
        "input": "#0b1625", "input_border": "#30445d", "selection": "#245b6e", "focus": "#55cdbb",
        "popup": "#14253a", "popup_text": "#e4edf7", "input_disabled_text": "#7c8da2",
        "button": "#1b3046", "button_border": "#344c66", "button_text": "#e4edf7",
        "button_hover": "#27435d", "button_hover_border": "#4e728e", "button_pressed": "#15273a",
        "primary": "#60d9c3", "primary_text": "#071b21", "primary_hover": "#8ae8d7",
        "button_disabled": "#17283b", "button_disabled_border": "#26394e", "button_disabled_text": "#6e839b",
        "check_border": "#526b83", "check": "#0d1827", "check_checked": "#5bd4be", "check_checked_border": "#285e5a",
        "table": "#0d1928", "table_alternate": "#111f30", "table_border": "#2a3d54", "grid": "#20334a",
        "table_selection": "#214456", "header": "#17283b", "header_text": "#b6c9dc", "header_border": "#2d435d",
        "scrollbar": "#0c1727", "scrollbar_handle": "#314b65", "splitter": "#20344a",
        "tooltip_text": "#edf7ff", "tooltip": "#24394f", "tooltip_border": "#50708b",
    },
    "light": {
        "background": "#f4f7fb", "text": "#1b2a3a", "sidebar": "#e8eef5", "divider": "#d3dce7",
        "card": "#ffffff", "card_border": "#d5dfea", "heading": "#0d1b2a",
        "logo": "#d5f1ec", "logo_text": "#0b6e62", "logo_border": "#8fd0c5",
        "muted": "#4f6276", "accent": "#0a6f63", "section": "#13212f", "stat": "#0a6f63",
        "status_text": "#0a5f55", "status": "#d6f0ea", "footer": "#56697d",
        "nav_text": "#34485c", "nav_selected": "#cdebe5", "nav_selected_text": "#06564c", "nav_hover": "#dce5ef",
        "input": "#ffffff", "input_border": "#b9c6d4", "selection": "#1b766c", "focus": "#13917f",
        "popup": "#ffffff", "popup_text": "#1b2a3a", "input_disabled_text": "#7f8fa1",
        "button": "#e8eef5", "button_border": "#c2cedb", "button_text": "#1b2a3a",
        "button_hover": "#dae4ee", "button_hover_border": "#a6b7c9", "button_pressed": "#cdd9e6",
        "primary": "#0b7568", "primary_text": "#ffffff", "primary_hover": "#08645a",
        "button_disabled": "#edf1f6", "button_disabled_border": "#d8e0e9", "button_disabled_text": "#8c9bab",
        "check_border": "#8394a8", "check": "#ffffff", "check_checked": "#13917f", "check_checked_border": "#cdebe5",
        "table": "#ffffff", "table_alternate": "#f4f7fa", "table_border": "#d3dce7", "grid": "#e2e8ef",
        "table_selection": "#1b766c", "header": "#ebf0f6", "header_text": "#2f4357", "header_border": "#d3dce7",
        "scrollbar": "#edf1f6", "scrollbar_handle": "#b5c2d0", "splitter": "#d3dce7",
        "tooltip_text": "#13212f", "tooltip": "#ffffff", "tooltip_border": "#b9c6d4",
    },
}

# Colors drawn with QPainter in the infrastructure graph, outside the style sheet.
GRAPH_COLORS = {
    "dark": {
        "background": "#0a1422", "edge": "#4b7096", "edge_ended": "#56677d", "node_outline": "#0b1220",
        "focus_outline": "#f1f7ff", "caption": "#c9d6e4", "unknown": "#aaaabb",
        "kinds": {"domain": "#63decb", "ip": "#6aa7ff", "prefix": "#9b8cff", "netblock": "#c08cff",
                  "asn": "#f2b84b", "organization": "#f27a7a", "certificate": "#8fd16a"},
    },
    "light": {
        "background": "#fbfcfe", "edge": "#687a8e", "edge_ended": "#848e99", "node_outline": "#ffffff",
        "focus_outline": "#0d1b2a", "caption": "#22344a", "unknown": "#66778a",
        "kinds": {"domain": "#0b7568", "ip": "#2463c4", "prefix": "#5b4bc4", "netblock": "#8a3fc0",
                  "asn": "#8a5a00", "organization": "#c03535", "certificate": "#3f7a1f"},
    },
}


def _checked(theme: str) -> str:
    if theme not in THEMES:
        raise ValueError(f"Unknown theme: {theme!r}")
    return theme


def stylesheet(theme: str) -> str:
    """Return the application style sheet for a known theme."""
    return _TEMPLATE.format(**_STYLE_COLORS[_checked(theme)])


def graph_colors(theme: str) -> dict:
    """Return the painter colors for the infrastructure graph of a known theme."""
    return GRAPH_COLORS[_checked(theme)]
