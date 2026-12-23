"""Unprivileged desktop interface for the CyberLab research workbench."""

from __future__ import annotations

import html
import json
import logging
import sys
import threading
from pathlib import Path
from typing import Callable

from datetime import datetime, timezone

from PySide6.QtCore import QEvent, QLibraryInfo, QLineF, QPointF, QSize, Qt, QThread, QTimer, QTranslator, Signal
from PySide6.QtGui import QBrush, QCloseEvent, QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractButton, QAbstractSpinBox, QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QGraphicsEllipseItem, QGraphicsItem,
    QGraphicsLineItem, QGraphicsScene, QGraphicsSimpleTextItem, QGraphicsView, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QSpinBox,
    QSplitter, QStackedWidget, QTabBar, QTableWidget, QTableWidgetItem, QTabWidget, QToolTip, QVBoxLayout,
    QWidget,
)

from .forensics import analyze_file, inspect_binary
from .code_review import review_python
from .network import tcp_scan, web_probe
from .storage import MAX_GRAPH_EXPORT_BYTES, Store, _plain_name, _text
from .utilities import compare_text, format_json
from . import ai, development, forensic_lab, i18n, intel, operations, themes
from . import __version__
from .i18n import Lazy, Number, Text, tr

LOGGER = logging.getLogger(__name__)
PAGE_NAMES = ("Overview", "Network", "Web & TLS", "File forensics", "Binary analysis",
              "History", "Daily tasks", "Servers", "Development", "AI assistant",
              "Code review", "Utilities", "Forensics lab", "Infrastructure intel")
LAB_PAGE = PAGE_NAMES.index("Forensics lab")
INTEL_PAGE = PAGE_NAMES.index("Infrastructure intel")
WATCH_INTERVALS = (("Every hour", 60), ("Every 6 hours", 360), ("Daily", 1440), ("Weekly", 10080))
MODULE_NAMES = {
    "network": "Network", "web": "Web & TLS", "forensics": "File forensics",
    "binary": "Binary analysis", "system": "Server snapshot", "logs": "Log review",
    "project": "Project inspection", "source": "Python source review", "assistant": "AI draft",
    "code_review": "Code review", "utilities": "Utilities",
    "evidence": "Evidence integrity", "disk_image": "Disk image", "memory": "Memory image",
    "metadata": "Metadata", "timeline": "Timeline", "intel": "Infrastructure intel",
}
THEME_NAMES = (("dark", "Dark"), ("light", "Light"))
TASK_CATEGORY_NAMES = {"daily": "Daily work", "server": "Server operations", "development": "Development"}
TASK_STATUS_NAMES = {"open": "Open", "done": "Done"}
# Dynamic property for widgets whose text is a name or data value that is never translated.
FIXED_TEXT = "i18nFixed"
_TEXT_SETTERS = {"text": "setText", "placeholder": "setPlaceholderText", "tooltip": "setToolTip",
                 "accessible": "setAccessibleName", "prefix": "setPrefix", "plain": "setPlainText"}


def literal_text(text: str) -> str:
    """Return text that tooltips and static message boxes show literally.

    Qt guesses the format there and has no plain-text switch for it. Markup in a registrant or
    certificate name would be rendered, and an image path in it opened, when the pointer rests on the node.
    """
    return "<qt>" + html.escape(text).replace("\n", "<br>") + "</qt>"


class _GraphEdge(QGraphicsLineItem):
    def __init__(self, edge: dict, source: "_GraphNode", target: "_GraphNode", colors: dict):
        super().__init__()
        self.edge, self.source, self.target = edge, source, target
        self.setZValue(-1)
        source.edges.append(self)
        target.edges.append(self)
        self.apply_colors(colors)
        self.retranslate()
        self.refresh()

    def apply_colors(self, colors: dict) -> None:
        ended = bool(self.edge.get("ended_at"))
        pen = QPen(QColor(colors["edge_ended" if ended else "edge"]), 1.4)
        if ended:
            pen.setStyle(Qt.PenStyle.DashLine)
        self.setPen(pen)

    def retranslate(self) -> None:
        edge = self.edge
        text = tr("{relation} [{provenance}]\nfirst seen {first}\nlast seen {last}", relation=edge["relation"],
                  provenance=edge["provenance"], first=edge["first_seen"][:19], last=edge["last_seen"][:19])
        if edge.get("ended_at"):
            text += "\n" + tr("ENDED {time}", time=edge["ended_at"][:19])
        self.setToolTip(literal_text(text))

    def refresh(self) -> None:
        self.setLine(QLineF(self.source.pos(), self.target.pos()))


class _GraphNode(QGraphicsEllipseItem):
    RADIUS = 11

    def __init__(self, node: dict, on_open: Callable[[int], None], focus: bool, colors: dict):
        radius = self.RADIUS + (5 if focus else 0)
        super().__init__(-radius, -radius, 2 * radius, 2 * radius)
        self.node, self.on_open, self.edges, self.focus = node, on_open, [], focus
        self.setFlags(QGraphicsItem.GraphicsItemFlag.ItemIsMovable | QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
                      | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges)
        text = node["value"] if len(node["value"]) <= 34 else node["value"][:31] + "…"
        self.caption = QGraphicsSimpleTextItem(text, self)
        self.caption.setFont(QFont("Segoe UI", 8))
        self.caption.setPos(radius + 3, -7)
        self.apply_colors(colors)
        self.retranslate()

    def apply_colors(self, colors: dict) -> None:
        self.setBrush(QBrush(QColor(colors["kinds"].get(self.node["kind"], colors["unknown"]))))
        self.setPen(QPen(QColor(colors["focus_outline" if self.focus else "node_outline"]), 2))
        self.caption.setBrush(QBrush(QColor(colors["caption"])))

    def retranslate(self) -> None:
        node = self.node
        self.setToolTip(literal_text(tr("{kind}: {value}\nfirst seen {first}\nlast seen {last}", kind=node["kind"],
                                           value=node["value"], first=node["first_seen"][:19],
                                           last=node["last_seen"][:19])))

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self.edges:
                edge.refresh()
        return super().itemChange(change, value)

    def mouseDoubleClickEvent(self, event) -> None:
        super().mouseDoubleClickEvent(event)
        entity_id, callback = self.node["id"], self.on_open
        # Rebuilding the scene deletes this item; never do that inside its own event handler.
        QTimer.singleShot(0, lambda: callback(entity_id))


class GraphView(QGraphicsView):
    """Pan with the mouse, zoom with the wheel, drag nodes, double-click to focus."""

    def __init__(self, colors: dict):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setMinimumHeight(430)
        self.nodes: dict[int, _GraphNode] = {}
        self.colors = colors
        self.setBackgroundBrush(QBrush(QColor(colors["background"])))

    def _items(self):
        return [item for item in self.scene().items() if isinstance(item, (_GraphNode, _GraphEdge))]

    def set_colors(self, colors: dict) -> None:
        """Restyle the current graph in place; node positions the user dragged are kept."""
        self.colors = colors
        self.setBackgroundBrush(QBrush(QColor(colors["background"])))
        for item in self._items():
            item.apply_colors(colors)

    def retranslate(self) -> None:
        for item in self._items():
            item.retranslate()

    def wheelEvent(self, event) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        scale = self.transform().m11() * factor
        if 0.15 <= scale <= 5:
            self.scale(factor, factor)

    def clear_graph(self) -> None:
        """Remove every item; the scene deletes them, so the node map must not outlive it."""
        self.nodes = {}
        self.scene().clear()

    def show_graph(self, graph: dict, on_open: Callable[[int], None]) -> None:
        self.clear_graph()
        scene = self.scene()
        positions = intel.layout(graph, graph.get("focus"))
        for node in graph["nodes"]:
            item = _GraphNode(node, on_open, node["id"] == graph.get("focus"), self.colors)
            x, y = positions.get(node["id"], (0.0, 0.0))
            item.setPos(QPointF(x, y))
            scene.addItem(item)
            self.nodes[node["id"]] = item
        for edge in graph["edges"]:
            if edge["source"] in self.nodes and edge["target"] in self.nodes:
                scene.addItem(_GraphEdge(edge, self.nodes[edge["source"]], self.nodes[edge["target"]],
                                         self.colors))
        rect = scene.itemsBoundingRect().adjusted(-80, -80, 80, 80)
        scene.setSceneRect(rect)
        self.resetTransform()
        if graph["nodes"]:
            self.fitInView(rect, Qt.AspectRatioMode.KeepAspectRatio)

    def selected_entity(self) -> int | None:
        for item in self.scene().selectedItems():
            if isinstance(item, _GraphNode):
                return item.node["id"]
        return None


def label(text: str, name: str | None = None, wrap: bool = False, fixed: bool = False) -> QLabel:
    """Create a plain-text label; fixed labels show names or values that are never translated."""
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(wrap)
    if name:
        widget.setObjectName(name)
    if fixed:
        widget.setProperty(FIXED_TEXT, True)
    return widget


class StatusLabel(QLabel):
    """One line of status text that ends in an ellipsis when the header is too narrow for it.

    text() stays complete, so a screen reader reads all of it, and the tooltip shows what was cut off.
    """

    MINIMUM_WIDTH = 90

    def __init__(self, text: str):
        super().__init__(text)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setObjectName("status")

    def minimumSizeHint(self) -> QSize:
        hint = super().minimumSizeHint()
        return QSize(min(hint.width(), self.MINIMUM_WIDTH), hint.height())

    def shown_text(self) -> str:
        if self.width() >= self.sizeHint().width():
            return self.text()
        return self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight, self.contentsRect().width())

    def paintEvent(self, event) -> None:
        shown = self.shown_text()
        if shown == self.text():
            super().paintEvent(event)
            return
        painter = QPainter(self)
        self.drawFrame(painter)
        self.style().drawItemText(painter, self.contentsRect(), self.alignment(), self.palette(), self.isEnabled(),
                                  shown, self.foregroundRole())
        painter.end()

    def event(self, event) -> bool:
        if event.type() == QEvent.Type.ToolTip and self.shown_text() != self.text():
            QToolTip.showText(event.globalPos(), literal_text(self.text()), self)
            return True
        return super().event(event)


def card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(20, 18, 20, 18)
    layout.setSpacing(12)
    return frame, layout


def show_message(parent: QWidget | None, title: str, text: str,
            icon: QMessageBox.Icon = QMessageBox.Icon.Warning) -> None:
    """Show a plain-text message; English interface text is translated, other text is shown as is."""
    dialog = QMessageBox(parent)
    dialog.setWindowTitle(tr(title))
    dialog.setIcon(icon)
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    dialog.setText(tr(text))
    dialog.setStandardButtons(QMessageBox.StandardButton.Ok)
    dialog.exec()


def record_table(columns: int, name: str) -> QTableWidget:
    """Create a read-only table of stored records; Tab leaves it and the arrow keys move inside it."""
    table = QTableWidget(0, columns)
    table.setAccessibleName(name)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setTabKeyNavigation(False)
    table.verticalHeader().setVisible(False)
    return table


def scrollable(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(widget)
    # Pages are laid out to fit the minimum window; with unusually wide fonts they must still be reachable.
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    return area


class Job(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, function: Callable, arguments: tuple, parent=None):
        super().__init__(parent)
        self.function = function
        self.arguments = arguments
        self.cancel_event = threading.Event()

    def run(self) -> None:
        try:
            result = self.function(*self.arguments, cancel=self.cancel_event)
            if self.cancel_event.is_set():
                self.failed.emit("Operation cancelled")
            else:
                self.succeeded.emit(result)
        except Exception as exc:
            LOGGER.warning("Analysis did not complete: %s", exc)
            self.failed.emit(str(exc) or type(exc).__name__)


class MainWindow(QMainWindow):
    """Single-job UI; every database access occurs on the main thread."""

    def __init__(self, store: Store | None = None):
        super().__init__()
        self.store = store if store is not None else Store()
        self.worker: Job | None = None
        self.active_module = ""
        self.active_project = ""
        self.close_pending = False
        self.last_records: dict[str, dict] = {}
        self.result_views: dict[str, QPlainTextEdit] = {}
        self.result_summaries: dict[str, QLabel] = {}
        self.export_buttons: dict[str, QPushButton] = {}
        self.explain_buttons: dict[str, QPushButton] = {}
        self.run_buttons: list[QPushButton] = []
        self.input_widgets: list[QWidget] = []
        self.history_record: dict | None = None
        self.task_record: dict | None = None
        self.visible_project = "Local lab"  # the name the open project is stored under; see _project_name
        self.project_known = True  # false while the database could not tell that name
        self.active_examiner = ""
        self.active_watch: dict | None = None
        self.unattended = False  # the current job was started by the watchlist timer
        self.unattended_problem: Text | None = None
        self.focus_before_job: QWidget | None = None
        self.custody_view: tuple[str, list[dict]] | None = None  # the log the custody status line is about
        self._table_records: dict[QTableWidget, list[dict]] = {}
        self.intel_graph_data: dict = {"nodes": [], "edges": []}
        self.intel_focus: int | None = None
        self.context_fields: list[QLineEdit] = []
        # (id(widget), attribute) -> (widget, attribute, English source rendered lazily)
        self._texts: dict[tuple[int, str], tuple[object, str, Text | Lazy]] = {}
        self._qt_translator: QTranslator | None = None
        self.language = self._stored_preference("language", i18n.LANGUAGE_CODES, i18n.DEFAULT_LANGUAGE)
        self.theme = self._stored_preference("theme", themes.THEMES, themes.DEFAULT_THEME)
        # Widgets are built from English source text, recorded once, then shown in the chosen language.
        i18n.set_language(i18n.DEFAULT_LANGUAGE)
        self.setWindowTitle(f"NetworkLuki CyberLab · v{__version__}")
        self.resize(1240, 850)
        self.setMinimumSize(960, 700)
        self.setStyleSheet(themes.stylesheet(self.theme))
        self._build_layout()
        self._record_interface_text()
        self.refresh_history()
        if self.language != i18n.DEFAULT_LANGUAGE:
            self._apply_language(self.language)
        self.language_choice.setCurrentIndex(self.language_choice.findData(self.language))
        self.theme_choice.setCurrentIndex(self.theme_choice.findData(self.theme))
        self.language_choice.currentIndexChanged.connect(self._language_chosen)
        self.theme_choice.currentIndexChanged.connect(self._theme_chosen)

    # Interface language and theme

    def _stored_preference(self, name: str, allowed: tuple[str, ...], default: str) -> str:
        try:
            value = self.store.get_preference(name)
        except Exception:
            LOGGER.exception("Could not read the %s preference; using the default", name)
            return default
        return value if value in allowed else default

    def _save_preference(self, name: str, value: str) -> None:
        try:
            self.store.set_preference(name, value)
        except Exception:
            LOGGER.exception("Could not save the %s preference", name)
            self._set_status("Setting applied but not saved")

    def set_language(self, code: str) -> None:
        """Switch the interface language and remember it, as choosing it in the header does."""
        if code not in i18n.LANGUAGE_CODES:
            raise ValueError(f"Unsupported interface language: {code!r}")
        self.language_choice.setCurrentIndex(self.language_choice.findData(code))

    def set_theme(self, theme: str) -> None:
        """Switch between the dark and light theme and remember it, as choosing it in the header does."""
        if theme not in themes.THEMES:
            raise ValueError(f"Unknown theme: {theme!r}")
        self.theme_choice.setCurrentIndex(self.theme_choice.findData(theme))

    def _language_chosen(self, index: int) -> None:
        code = self.language_choice.itemData(index)
        if code in i18n.LANGUAGE_CODES and code != self.language:
            self._apply_language(code)
            self._save_preference("language", code)

    def _theme_chosen(self, index: int) -> None:
        theme = self.theme_choice.itemData(index)
        if theme in themes.THEMES and theme != self.theme:
            self._apply_theme(theme)
            self._save_preference("theme", theme)

    def _apply_theme(self, theme: str) -> None:
        self.theme = theme
        self.setStyleSheet(themes.stylesheet(theme))
        colors = themes.graph_colors(theme)
        self.intel_view.set_colors(colors)
        for kind, swatch in self.intel_legend.items():
            swatch.setStyleSheet(f"color: {colors['kinds'][kind]}; background: transparent;")

    def _apply_language(self, code: str) -> None:
        i18n.set_language(code)
        self.language = code
        self._install_qt_translation(code)
        for widget, attribute, text in list(self._texts.values()):
            try:
                self._write_text(widget, attribute, str(text))
            except RuntimeError:  # the underlying Qt object no longer exists
                continue
        self.intel_view.retranslate()
        # Tables generated from stored data are rendered again in the new language.
        self._refresh_project_views(graph=False)

    def _install_qt_translation(self, code: str) -> None:
        """Translate Qt's own dialog texts, such as standard buttons, when Qt ships that language."""
        app = QApplication.instance()
        if self._qt_translator is not None:
            app.removeTranslator(self._qt_translator)
            self._qt_translator.deleteLater()
            self._qt_translator = None
        if code == i18n.DEFAULT_LANGUAGE:
            return
        translator = QTranslator(self)
        if translator.load(f"qtbase_{code}", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
            app.installTranslator(translator)
            self._qt_translator = translator
        else:
            LOGGER.info("Qt translation qtbase_%s is unavailable; standard dialog buttons stay in English", code)
            translator.deleteLater()

    def _record(self, widget, attribute: str, text: Text | Lazy) -> None:
        self._texts[(id(widget), attribute)] = (widget, attribute, text)

    def _record_interface_text(self) -> None:
        """Record each English interface string once, so a language change can retranslate it in place."""
        def record(widget, attribute: str, text: str) -> None:
            if text and (id(widget), attribute) not in self._texts:
                self._record(widget, attribute, Text(text))

        for widget in self.findChildren(QWidget):
            if isinstance(widget.parent(), (QTabBar, QAbstractSpinBox, QComboBox)):
                continue  # parts of Qt's own widgets; Qt translates their texts itself
            fixed = bool(widget.property(FIXED_TEXT))
            record(widget, "tooltip", widget.toolTip())
            record(widget, "accessible", widget.accessibleName())
            if isinstance(widget, (QLineEdit, QPlainTextEdit)):
                record(widget, "placeholder", widget.placeholderText())
            if fixed:
                continue
            if isinstance(widget, (QLabel, QAbstractButton)):
                record(widget, "text", widget.text())
            elif isinstance(widget, QSpinBox):
                record(widget, "prefix", widget.prefix())
            elif isinstance(widget, QComboBox):
                for index in range(widget.count()):
                    record(widget, f"item:{index}", widget.itemText(index))
            elif isinstance(widget, QTabWidget):
                for index in range(widget.count()):
                    record(widget, f"tab:{index}", widget.tabText(index))
            elif isinstance(widget, QTableWidget):
                for index in range(widget.columnCount()):
                    item = widget.horizontalHeaderItem(index)
                    if item is not None:
                        record(widget, f"header:{index}", item.text())
            elif isinstance(widget, QListWidget):
                for index in range(widget.count()):
                    record(widget, f"item:{index}", widget.item(index).text())

    @staticmethod
    def _write_text(widget, attribute: str, text: str) -> None:
        kind, _separator, index = attribute.partition(":")
        if kind == "item" and isinstance(widget, QComboBox):
            widget.setItemText(int(index), text)
        elif kind == "item":
            widget.item(int(index)).setText(text)
        elif kind == "tab":
            widget.setTabText(int(index), text)
        elif kind == "header":
            widget.horizontalHeaderItem(int(index)).setText(text)
        else:
            getattr(widget, _TEXT_SETTERS[kind])(text)

    def _set_text(self, widget: QLabel | QAbstractButton, source: str | Text, /, **values) -> None:
        """Show translated text that is re-rendered with the same values after a language change.

        The parameters are positional-only, so a placeholder can have any name, "source" included.
        """
        text = source if isinstance(source, Text) else Text(source, **values)
        self._record(widget, "text", text)
        widget.setText(str(text))

    def _set_plain(self, view: QPlainTextEdit, text: Text | Lazy | str) -> None:
        """Fill a read-only view with interface text that follows later language changes."""
        content = Lazy(lambda: text) if isinstance(text, str) else text
        self._record(view, "plain", content)
        view.setPlainText(str(content))

    def _show_output(self, view: QPlainTextEdit, output: str) -> None:
        """Fill a view with a result, which later language changes must not replace with earlier interface text."""
        self._texts.pop((id(view), "plain"), None)
        view.setPlainText(output)

    def _show_records(self, table: QTableWidget, records: list[dict], cells: Callable[[dict], tuple]) -> None:
        """Fill a table with stored records, keeping the selected record and the scroll position.

        The records stay in Python and are looked up by row. Item data would convert them to a QVariant, which
        raises for JSON values it cannot hold, such as an integer of 2**63 or more from a damaged disk image.
        """
        def key(record: dict) -> tuple:
            return record.get("project"), record.get("id", record.get("sequence"))

        kept = self._selected_record(table)
        column, scrolled = max(table.currentColumn(), 0), table.verticalScrollBar().value()
        table.blockSignals(True)
        try:
            table.setRowCount(0)
            self._table_records[table] = records
            table.setRowCount(len(records))
            for row, record in enumerate(records):
                for index, value in enumerate(cells(record)):
                    table.setItem(row, index, QTableWidgetItem(str(value)))
            row = next((row for row, record in enumerate(records) if kept and key(record) == key(kept)), None)
            if row is not None:
                table.setCurrentCell(row, column)
            table.doItemsLayout()  # the scroll range follows the new rows only after a layout
            table.verticalScrollBar().setValue(scrolled)
        finally:
            table.blockSignals(False)

    def _selected_record(self, table: QTableWidget) -> dict | None:
        selected, records = table.selectionModel().selectedIndexes(), self._table_records.get(table, [])
        return records[selected[0].row()] if selected and selected[0].row() < len(records) else None

    def _set_status(self, source: str, /, **values) -> None:
        self._set_text(self.status, source, **values)

    def _build_layout(self) -> None:
        root = QWidget()
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(224)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(20, 22, 20, 16)
        brand = label("NL", "logo", fixed=True)
        brand.setFixedSize(49, 49)
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addWidget(brand)
        side.addSpacing(13)
        side.addWidget(label("NetworkLuki", "wordmark", fixed=True))
        side.addWidget(label("CYBERLAB", "eyebrow", fixed=True))
        side.addSpacing(14)
        self.navigation = QListWidget()
        self.navigation.setObjectName("navigation")
        self.navigation.setAccessibleName("Pages")
        for name in PAGE_NAMES:
            self.navigation.addItem(QListWidgetItem(name))
        self.navigation.currentRowChanged.connect(self._navigate)
        side.addWidget(self.navigation, 1)
        side.addWidget(label(f"v{__version__}", "eyebrow", fixed=True))
        side.addWidget(label("Local results\nNo administrator privileges required", "footer", True))
        outer.addWidget(sidebar)

        body = QVBoxLayout()
        body.setSpacing(0)
        header = QFrame()
        header.setObjectName("header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(28, 18, 28, 18)
        header_layout.addWidget(label("PROJECT", "eyebrow"))
        self.project = QLineEdit("Local lab")
        self.project.setMaxLength(100)
        # 240 pixels where they fit; in a narrow window a long status takes some of them.
        self.project.setMinimumWidth(150)
        self.project.setMaximumWidth(240)
        self.project.setAccessibleName("Project name")
        self.project.editingFinished.connect(self._project_edited)
        QApplication.instance().focusChanged.connect(self._focus_moved)
        header_layout.addWidget(self.project, 1)
        header_layout.addStretch()
        self.status = StatusLabel("Ready")
        header_layout.addWidget(self.status)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_job)
        header_layout.addWidget(self.cancel_button)
        self.language_choice = QComboBox()
        for code, name in i18n.LANGUAGES:
            self.language_choice.addItem(name, code)
        self.language_choice.setProperty(FIXED_TEXT, True)  # each language is listed by its own name
        self.language_choice.setAccessibleName("Interface language")
        self.language_choice.setToolTip("Interface language")
        header_layout.addWidget(self.language_choice)
        self.theme_choice = QComboBox()
        for theme, title in THEME_NAMES:
            self.theme_choice.addItem(title, theme)
        self.theme_choice.setAccessibleName("Color theme")
        self.theme_choice.setToolTip("Color theme")
        header_layout.addWidget(self.theme_choice)
        body.addWidget(header)

        self.pages = QStackedWidget()
        self.pages.addWidget(scrollable(self._overview_page()))
        self.pages.addWidget(scrollable(self._network_page()))
        self.pages.addWidget(scrollable(self._web_page()))
        self.pages.addWidget(scrollable(self._file_page(False)))
        self.pages.addWidget(scrollable(self._file_page(True)))
        self.pages.addWidget(scrollable(self._history_page()))
        self.pages.addWidget(scrollable(self._tasks_page()))
        self.pages.addWidget(scrollable(self._servers_page()))
        self.pages.addWidget(scrollable(self._development_page()))
        self.pages.addWidget(scrollable(self._assistant_page()))
        self.pages.addWidget(scrollable(self._code_review_page()))
        self.pages.addWidget(scrollable(self._utilities_page()))
        self.pages.addWidget(scrollable(self._lab_page()))
        self.pages.addWidget(scrollable(self._intel_page()))
        for index, name in enumerate(PAGE_NAMES):
            self.pages.widget(index).setAccessibleName(name)
        body.addWidget(self.pages, 1)
        footer = QWidget()
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(28, 12, 20, 15)
        self.footer_author = label("Skapat av Luki Hackwell", "footer", fixed=True)
        self.footer_powered = label("Powered by networkluki.com", "footer", fixed=True)
        self.footer_powered.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        footer_layout.addWidget(self.footer_author)
        footer_layout.addStretch(1)
        footer_layout.addWidget(self.footer_powered)
        body.addWidget(footer)
        outer.addLayout(body, 1)
        self.setCentralWidget(root)
        self.project.textChanged.connect(self._project_changed)
        self.navigation.setCurrentRow(0)

    def _page(self, eyebrow: str, title: str, description: str) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 25, 28, 18)
        layout.setSpacing(15)
        layout.addWidget(label(eyebrow, "eyebrow"))
        layout.addWidget(label(title, "title"))
        layout.addWidget(label(description, "muted", True))
        return page, layout

    def _overview_page(self) -> QWidget:
        page, layout = self._page(
            "YOUR UNIFIED WORKSPACE", "Plan. Inspect. Understand.",
            "Digital forensics, infrastructure intelligence, daily work, server observations and development reviews — "
            "connected by project, evidence and optional AI assistance.",
        )
        investigation = QHBoxLayout()
        self.overview_investigation_buttons: dict[int, QPushButton] = {}
        for eyebrow, title, description, button_text, destination in (
            ("FORENSICS / EVIDENCE", "Digital Forensics Intelligence Lab",
             "Hash and verify evidence, analyze disk and memory images, extract metadata, rebuild timelines and keep a "
             "hash-chained chain of custody with case reports.", "Open Forensics lab", LAB_PAGE),
            ("INTELLIGENCE / PUBLIC INFRASTRUCTURE", "Infrastructure intel",
             "Map domains, IP addresses, AS numbers and certificates from DNS, RDAP and CT with DNSSEC validation, "
             "history, a knowledge graph and watchlists.", "Open Infrastructure intel", INTEL_PAGE),
        ):
            frame, content = card()
            frame.setMinimumWidth(0)
            content.addWidget(label(eyebrow, "eyebrow"))
            content.addWidget(label(title, "section"))
            content.addWidget(label(description, "muted", True))
            button = QPushButton(button_text)
            button.setObjectName("primary")
            button.clicked.connect(lambda checked=False, row=destination: self.navigation.setCurrentRow(row))
            content.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
            self.overview_investigation_buttons[destination] = button
            investigation.addWidget(frame, 1)
        layout.addLayout(investigation)
        focus = QHBoxLayout()
        for eyebrow, title, description, destination in (
            ("01 / EVERYDAY", "Daily tasks", "Track work, due dates and review tasks linked to evidence.", 6),
            ("02 / OPERATIONS", "Servers", "Inspect system snapshots and review bounded log evidence.", 7),
            ("03 / DEVELOPMENT", "Development", "Inventory a project and review Python source without executing it.", 8),
        ):
            frame, content = card()
            frame.setMinimumWidth(0)
            content.addWidget(label(eyebrow, "eyebrow"))
            content.addWidget(label(title, "section"))
            content.addWidget(label(description, "muted", True))
            button = QPushButton("Open workspace")
            button.clicked.connect(lambda checked=False, row=destination: self.navigation.setCurrentRow(row))
            content.addWidget(button)
            focus.addWidget(frame, 1)
        layout.addLayout(focus)
        assistant_frame, assistant_content = card()
        assistant_content.addWidget(label("AI ASSISTANT / EXPLICIT INPUT", "eyebrow"))
        assistant_content.addWidget(label("Review the evidence. Then ask for an explanation.", "section", True))
        assistant_content.addWidget(label("Use an installed Ollama model to draft explanations. You choose the text to send; AI output remains unverified and never runs commands.", "muted", True))
        ai_button = QPushButton("Open AI assistant")
        ai_button.clicked.connect(lambda: self.navigation.setCurrentRow(9))
        assistant_content.addWidget(ai_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(assistant_frame)
        self.workspace_task_summary = label("No tasks yet.", "muted", True)
        layout.addWidget(self.workspace_task_summary)
        stats = QHBoxLayout()
        self.stat_results = label("0", "stat", fixed=True)
        self.stat_network = label("0", "stat", fixed=True)
        self.stat_files = label("0", "stat", fixed=True)
        for value, caption in ((self.stat_results, "Project results shown"),
                               (self.stat_network, "Network and web results"),
                               (self.stat_files, "File, forensic and binary results")):
            frame, content = card()
            content.addWidget(value)
            content.addWidget(label(caption, "muted", True))
            stats.addWidget(frame)
        layout.addLayout(stats)
        layout.addWidget(label("Security research tools", "section"))
        grid = QGridLayout()
        grid.setSpacing(13)
        tools = (
            ("01  /  NETWORK", "TCP connect", "Check selected ports on an explicitly specified IP address.", 1),
            ("02  /  WEB", "HTTP/TLS HEAD", "Read response headers and TLS details from a selected target.", 2),
            ("03  /  FORENSICS", "SHA-256 / SHA-512", "Calculate file hashes and record basic file information.", 3),
            ("04  /  BINARY ANALYSIS", "Strings / hex", "Inspect signatures, strings and hex without running the file.", 4),
            ("05  /  CODE REVIEW", "Python AST review", "Find five bounded risky-code patterns without executing source.", 10),
            ("06  /  UTILITIES", "JSON / text comparison", "Format strict JSON and compare bounded text locally.", 11),
        )
        for index, (eyebrow, title, description, destination) in enumerate(tools):
            frame, content = card()
            content.addWidget(label(eyebrow, "eyebrow"))
            content.addWidget(label(title, "section"))
            content.addWidget(label(description, "muted", True))
            button = QPushButton("Open tool")
            button.clicked.connect(lambda checked=False, row=destination: self.navigation.setCurrentRow(row))
            content.addWidget(button)
            grid.addWidget(frame, index // 2, index % 2)
        layout.addLayout(grid)
        layout.addWidget(label("Observations support further analysis; they do not certify that a system is secure.", "muted", True))
        layout.addStretch()
        return page

    def _network_page(self) -> QWidget:
        page, layout = self._page("NETWORK / TCP", "Network check",
                                  "One IP address and up to 128 ports per run. No automatic target discovery.")
        frame, content = card()
        row = QHBoxLayout()
        target_column = QVBoxLayout()
        target_column.addWidget(label("Target · IPv4 or IPv6", "muted"))
        self.network_target = QLineEdit("127.0.0.1")
        self.network_target.setMaxLength(64)
        self.network_target.setAccessibleName("Target · IPv4 or IPv6")
        target_column.addWidget(self.network_target)
        ports_column = QVBoxLayout()
        ports_column.addWidget(label("TCP ports · comma-separated or ranges", "muted"))
        self.network_ports = QLineEdit("22,80,443,8080,8443")
        self.network_ports.setMaxLength(1500)
        self.network_ports.setAccessibleName("TCP ports · comma-separated or ranges")
        ports_column.addWidget(self.network_ports)
        row.addLayout(target_column)
        row.addLayout(ports_column, 2)
        content.addLayout(row)
        self.network_authorized = QCheckBox("I am authorized to check the specified IP address and ports.")
        self.network_target.textChanged.connect(lambda: self.network_authorized.setChecked(False))
        self.network_ports.textChanged.connect(lambda: self.network_authorized.setChecked(False))
        content.addWidget(self.network_authorized)
        button = self._run_button("Check TCP ports", self.start_network)
        content.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("network", layout)
        return page

    def _web_page(self) -> QWidget:
        page, layout = self._page("WEB / HTTP / TLS", "Web & TLS",
                                  "One HEAD request to the selected URL. Redirects are not followed and TLS certificates are verified.")
        frame, content = card()
        content.addWidget(label("URL · http:// or https://", "muted"))
        self.web_url = QLineEdit()
        self.web_url.setMaxLength(2048)
        self.web_url.setAccessibleName("URL · http:// or https://")
        self.web_url.setPlaceholderText("https://your-test-environment.example/")
        content.addWidget(self.web_url)
        self.web_authorized = QCheckBox("I am authorized to check the specified web target.")
        self.web_url.textChanged.connect(lambda: self.web_authorized.setChecked(False))
        content.addWidget(self.web_authorized)
        content.addWidget(self._run_button("Inspect HTTP and TLS", self.start_web), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("web", layout)
        return page

    def _file_page(self, binary: bool) -> QWidget:
        module = "binary" if binary else "forensics"
        page, layout = self._page(
            "STATIC / READ ONLY" if binary else "EVIDENCE / READ ONLY",
            "Static binary analysis" if binary else "File forensics",
            "View the file signature, ASCII strings and hex. The file is never executed. This is not a disassembler."
            if binary else "Calculate SHA-256 and SHA-512 in a single read. The source file content is not modified.",
        )
        frame, content = card()
        content.addWidget(label("Local file", "muted"))
        row = QHBoxLayout()
        field = QLineEdit()
        field.setReadOnly(True)
        field.setPlaceholderText("Select a regular file to inspect…")
        field.setAccessibleName("Local file")
        button = QPushButton("Choose file…")
        button.clicked.connect(lambda: self.choose_file(field))
        self.context_fields.append(field)
        row.addWidget(field, 1)
        row.addWidget(button)
        content.addLayout(row)
        content.addWidget(label(
            "Reads up to 4 MiB. Displays a limited set of strings and a short hex preview."
            if binary else "Up to 2 GiB per file in this release. Files changed during inspection cannot produce a stable result.",
            "muted", True,
        ))
        content.addWidget(self._run_button(
            "Inspect binary file" if binary else "Calculate file hashes",
            lambda: self.start_file(module, field.text()),
        ), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area(module, layout)
        return page

    def _code_review_page(self) -> QWidget:
        page, layout = self._page(
            "SECURITY / STATIC REVIEW", "Python code review",
            "Read-only checks for risky Python constructs. Findings require human review; "
            "an empty result does not establish that code is safe.",
        )
        frame, content = card()
        content.addWidget(label("Python source · .py or .pyw · UTF-8 · up to 256 KiB", "muted", True))
        row = QHBoxLayout()
        self.code_path = QLineEdit()
        self.code_path.setReadOnly(True)
        self.code_path.setPlaceholderText("Select a Python source file…")
        self.code_path.setAccessibleName("Python source path")
        choose = QPushButton("Choose file…")
        choose.clicked.connect(lambda: self.choose_file(self.code_path))
        self.context_fields.append(self.code_path)
        row.addWidget(self.code_path, 1)
        row.addWidget(choose)
        content.addLayout(row)
        content.addWidget(self._run_button("Review Python source", self.start_code_review),
                          0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("code_review", layout)
        return page

    def _text_input(self, placeholder: str, accessible_name: str) -> QPlainTextEdit:
        field = QPlainTextEdit()
        field.setPlaceholderText(placeholder)
        field.setAccessibleName(accessible_name)
        field.setTabChangesFocus(True)
        field.setFont(QFont("monospace", 10))
        field.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        field.setMinimumHeight(130)
        field.setMaximumHeight(230)
        return field

    def _utilities_page(self) -> QWidget:
        page, layout = self._page(
            "EVERYDAY TOOLS / LOCAL", "JSON & text utilities",
            "Format JSON or compare two texts. Results are saved to the current project; "
            "avoid pasting secrets you do not want in local history.",
        )
        tabs = QTabWidget()
        tabs.setAccessibleName("Utilities")
        json_page = QWidget()
        json_layout = QVBoxLayout(json_page)
        json_layout.addWidget(label("JSON · up to 128 KiB · nesting depth up to 64", "muted", True))
        self.json_input = self._text_input('Paste JSON, for example {"service": "apache"}', "JSON input")
        json_layout.addWidget(self.json_input)
        json_layout.addWidget(self._run_button("Validate and format JSON", self.start_json),
                              0, Qt.AlignmentFlag.AlignLeft)
        tabs.addTab(json_page, "JSON formatter")
        diff_page = QWidget()
        diff_layout = QVBoxLayout(diff_page)
        diff_layout.addWidget(label("Each text: up to 128 KiB and 1,000 lines. Output: up to 256 KiB.", "muted", True))
        row = QHBoxLayout()
        self.diff_before = self._text_input("Before", "Text before")
        self.diff_after = self._text_input("After", "Text after")
        row.addWidget(self.diff_before)
        row.addWidget(self.diff_after)
        diff_layout.addLayout(row)
        diff_layout.addWidget(self._run_button("Compare text", self.start_diff),
                              0, Qt.AlignmentFlag.AlignLeft)
        tabs.addTab(diff_page, "Text comparison")
        layout.addWidget(tabs)
        self.input_widgets.append(tabs)
        self._result_area("utilities", layout)
        return page

    def _run_button(self, text: str, callback: Callable) -> QPushButton:
        button = QPushButton(text)
        button.setObjectName("primary")
        button.clicked.connect(callback)
        self.run_buttons.append(button)
        return button

    def _result_area(self, module: str, layout: QVBoxLayout) -> None:
        row = QHBoxLayout()
        row.addWidget(label("Results", "section"))
        row.addStretch()
        if module != "assistant":
            explain_button = QPushButton("Use in AI")
            explain_button.setEnabled(False)
            explain_button.clicked.connect(lambda: self.prepare_assistant(self.last_records.get(module)))
            self.explain_buttons[module] = explain_button
            row.addWidget(explain_button)
        if module == "utilities":
            self.copy_utility = QPushButton("Copy output")
            self.copy_utility.setEnabled(False)
            self.copy_utility.clicked.connect(self.copy_utility_output)
            row.addWidget(self.copy_utility)
        export = QPushButton("Export JSON")
        export.setEnabled(False)
        export.clicked.connect(lambda: self.export_record(self.last_records.get(module)))
        self.export_buttons[module] = export
        row.addWidget(export)
        layout.addLayout(row)
        layout.addWidget(label("Exports may contain sensitive file paths, strings and network details.", "muted", True))
        summary = label("No analysis has been run yet.", "muted", True)
        self.result_summaries[module] = summary
        layout.addWidget(summary)
        result = QPlainTextEdit()
        result.setReadOnly(True)
        result.setFont(QFont("monospace", 10))
        result.setPlaceholderText("Verifiable observations appear here after a run.")
        result.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        result.setMinimumHeight(140)
        name = Text("Results: {module}", module=Text(MODULE_NAMES[module]))  # some pages have several results
        self._record(result, "accessible", name)
        result.setAccessibleName(str(name))
        self.result_views[module] = result
        layout.addWidget(result, 1)

    def _history_page(self) -> QWidget:
        page, layout = self._page("PROJECT / EVIDENCE", "History",
                                  "The latest 200 saved results for the selected project. Exports may contain sensitive file paths, strings and network details.")
        toolbar = QHBoxLayout()
        self.history_count = label("", "muted", True)
        self.history_count.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        toolbar.addWidget(self.history_count, 1)
        toolbar.addStretch()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_history)
        toolbar.addWidget(refresh)
        self.history_export = QPushButton("Export JSON")
        self.history_export.setEnabled(False)
        self.history_export.clicked.connect(lambda: self.export_record(self.history_record))
        toolbar.addWidget(self.history_export)
        self.history_ai = QPushButton("Use in AI")
        self.history_ai.setEnabled(False)
        self.history_ai.clicked.connect(self.use_history_in_ai)
        toolbar.addWidget(self.history_ai)
        self.history_task = QPushButton("Create review task")
        self.history_task.setEnabled(False)
        self.history_task.clicked.connect(self.create_review_task)
        toolbar.addWidget(self.history_task)
        layout.addLayout(toolbar)
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.history = record_table(4, "History")
        self.history.setHorizontalHeaderLabels(["Time (UTC)", "Module", "Target / file", "ID"])
        self.history.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.history.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.history.setAlternatingRowColors(True)
        self.history.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.history.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.history.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.history.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.history.itemSelectionChanged.connect(self._select_history)
        splitter.addWidget(self.history)
        self.history_preview = QPlainTextEdit()
        self.history_preview.setReadOnly(True)
        self.history_preview.setFont(QFont("monospace", 10))
        self.history_preview.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.history_preview.setPlaceholderText("Select a saved result above.")
        self.history_preview.setAccessibleName("Selected result")
        splitter.addWidget(self.history_preview)
        splitter.setSizes([250, 300])
        layout.addWidget(splitter, 1)
        return page

    def _tasks_page(self) -> QWidget:
        page, layout = self._page("EVERYDAY / PROJECT TASKS", "Daily tasks",
                                  "Keep a project checklist and follow up on observations. Tasks never execute system changes.")
        frame, content = card()
        content.addWidget(label("Task", "muted"))
        self.task_title = QLineEdit()
        self.task_title.setMaxLength(200)
        self.task_title.setPlaceholderText("What needs attention?")
        self.task_title.setAccessibleName("Task title")
        content.addWidget(self.task_title)
        row = QHBoxLayout()
        self.task_category = QComboBox()
        for value, title in TASK_CATEGORY_NAMES.items():
            self.task_category.addItem(title, value)
        self.task_category.setAccessibleName("Task area")
        self.task_due = QLineEdit()
        self.task_due.setMaxLength(10)
        self.task_due.setPlaceholderText("Due date · YYYY-MM-DD · optional")
        self.task_due.setAccessibleName("Optional task due date")
        row.addWidget(self.task_category, 1)
        row.addWidget(self.task_due, 2)
        content.addLayout(row)
        content.addWidget(self._run_button("Add task", self.add_task), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        toolbar = QHBoxLayout()
        self.task_summary = label("No tasks yet.", "muted", True)
        toolbar.addWidget(self.task_summary, 1)
        self.task_toggle = QPushButton("Mark done")
        self.task_toggle.setEnabled(False)
        self.task_toggle.clicked.connect(self.toggle_task)
        toolbar.addWidget(self.task_toggle)
        layout.addLayout(toolbar)
        self.tasks = record_table(4, "Daily tasks")
        self.tasks.setHorizontalHeaderLabels(["Task", "Area", "Due", "Status"])
        self.tasks.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tasks.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tasks.setAlternatingRowColors(True)
        self.tasks.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in (1, 2, 3):
            self.tasks.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.tasks.itemSelectionChanged.connect(self._select_task)
        self.tasks.setMinimumHeight(240)
        layout.addWidget(self.tasks, 1)
        self.task_evidence = label("Select a task to view its evidence reference. Showing up to 200 tasks.", "muted", True)
        layout.addWidget(self.task_evidence)
        return page

    def _path_field(self, content: QVBoxLayout, caption: str, *, directory: bool = False,
                    file_filter: str = "All files (*)") -> QLineEdit:
        content.addWidget(label(caption, "muted"))
        row = QHBoxLayout()
        field = QLineEdit()
        field.setReadOnly(True)
        field.setPlaceholderText("Choose a folder…" if directory else "Choose a file…")
        field.setAccessibleName(caption)
        button = QPushButton("Browse…")

        def choose() -> None:
            if directory:
                path = QFileDialog.getExistingDirectory(self, tr(caption))
            else:
                path, _ = QFileDialog.getOpenFileName(self, tr(caption), "", tr(file_filter))
            if path:
                field.setText(path)

        button.clicked.connect(choose)
        row.addWidget(field, 1)
        row.addWidget(button)
        content.addLayout(row)
        self.context_fields.append(field)
        return field

    def _servers_page(self) -> QWidget:
        page, layout = self._page("OPERATIONS / READ-ONLY EVIDENCE", "Servers",
                                  "Collect a snapshot of this computer, import a server snapshot, or review a log. Imports are observations supplied by the file, not verified server identity.")
        frame, content = card()
        content.addWidget(label("System snapshot", "section"))
        content.addWidget(label("Snapshots are captured on demand. Remote machines can export JSON with the included collect_snapshot.py tool; no remote commands or agents are started by this page.", "muted", True))
        content.addWidget(self._run_button("Collect this computer", self.start_system_snapshot), 0, Qt.AlignmentFlag.AlignLeft)
        self.snapshot_path = self._path_field(content, "Server snapshot JSON", file_filter="JSON files (*.json);;All files (*)")
        content.addWidget(self._run_button("Import snapshot", self.start_snapshot_import), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("system", layout)
        frame, content = card()
        content.addWidget(label("Log review", "section"))
        self.log_path = self._path_field(content, "UTF-8 log file", file_filter="Log files (*.log *.txt);;All files (*)")
        content.addWidget(label("Reviews a bounded text file and reports matching lines. A warning or error keyword is a signal for investigation, not proof of an incident.", "muted", True))
        content.addWidget(self._run_button("Review log", self.start_log_review), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("logs", layout)
        return page

    def _development_page(self) -> QWidget:
        page, layout = self._page("DEVELOPMENT / READ-ONLY REVIEW", "Development",
                                  "Inventory local project files and review selected Python source. No project code, Git hooks, plugins or build commands are executed.")
        frame, content = card()
        content.addWidget(label("Project inventory", "section"))
        self.development_path = self._path_field(content, "Project folder", directory=True)
        content.addWidget(label("The bounded inventory identifies file types and common project files. Skipped paths and limits are included in the result.", "muted", True))
        content.addWidget(self._run_button("Inspect project", self.start_project_inspection), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("project", layout)
        frame, content = card()
        content.addWidget(label("Python source review", "section"))
        self.source_path = self._path_field(content, "Python source file", file_filter="Python files (*.py *.pyw)")
        content.addWidget(label("Static review signals require human investigation. They are not verified vulnerabilities or a complete security audit.", "muted", True))
        content.addWidget(self._run_button("Review Python source", self.start_source_review), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("source", layout)
        return page

    def _assistant_page(self) -> QWidget:
        page, layout = self._page("ASSISTANT / HUMAN REVIEW", "AI assistant",
                                  "Draft an explanation of text you choose. AI interpretations are unverified; the assistant cannot execute commands or make system changes.")
        frame, content = card()
        content.addWidget(label("Ollama service · loopback address only", "muted"))
        self.ai_endpoint = QLineEdit("http://127.0.0.1:11434")
        self.ai_endpoint.setMaxLength(256)
        self.ai_endpoint.setAccessibleName("Ollama loopback endpoint")
        content.addWidget(self.ai_endpoint)
        model_row = QHBoxLayout()
        self.ai_model = QComboBox()
        self.ai_model.setEditable(False)
        self.ai_model.setAccessibleName("Installed Ollama model")
        self.ai_model.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.ai_model.setMinimumContentsLength(12)
        model_row.addWidget(self.ai_model, 1)
        model_row.addWidget(self._run_button("Load models", self.load_ai_models))
        content.addLayout(model_row)
        self.ai_model_status = label("No connection has been made. Load the available models when you are ready.", "muted", True)
        content.addWidget(self.ai_model_status)
        content.addWidget(label("Ollama must use a downloaded local model. CyberLab cannot verify the server's privacy settings.", "muted", True))
        content.addWidget(label("Question", "muted"))
        self.ai_question = QPlainTextEdit()
        self.ai_question.setMaximumHeight(84)
        self.ai_question.setTabChangesFocus(True)
        self.ai_question.setPlaceholderText("What should be explained or reviewed?")
        self.ai_question.setAccessibleName("Question for the AI assistant")
        content.addWidget(self.ai_question)
        content.addWidget(label("Evidence preview · edit or remove sensitive details before sending", "muted", True))
        self.ai_evidence = QPlainTextEdit()
        self.ai_evidence.setMinimumHeight(170)
        self.ai_evidence.setTabChangesFocus(True)
        self.ai_evidence.setPlaceholderText("Paste the text to review, or select a saved result in History and choose Use in AI.")
        self.ai_evidence.setAccessibleName("Reviewed evidence to send to Ollama")
        content.addWidget(self.ai_evidence)
        self.ai_budget = label("", "muted", True)
        self._show_ai_budget(0, 0)
        content.addWidget(self.ai_budget)
        content.addWidget(label("Your question, reviewed evidence and AI answer are saved in local history without encryption. Redact sensitive details before sending.", "muted", True))
        self.ai_consent = QCheckBox("I reviewed this text and configured Ollama with cloud features disabled.")
        self.ai_consent.setAccessibleName("Confirm evidence review and disabled Ollama cloud features")
        content.addWidget(self.ai_consent)
        content.addWidget(self._run_button("Generate explanation", self.start_ai_explanation), 0, Qt.AlignmentFlag.AlignLeft)
        self.ai_endpoint.textChanged.connect(self._ai_endpoint_changed)
        self.ai_model.currentIndexChanged.connect(self._invalidate_ai_consent)
        self.ai_question.textChanged.connect(self._ai_text_changed)
        self.ai_evidence.textChanged.connect(self._ai_text_changed)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("assistant", layout)
        self.result_views["assistant"].setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.result_views["assistant"].setPlaceholderText("Unverified AI draft. Review its claims against the original evidence.")
        return page

    def _lab_path_tab(self, tabs: QTabWidget, title: str, module: str, caption: str, description: str,
                      button_text: str, function: Callable, *, directory: bool = False) -> None:
        tab = QWidget()
        tab_layout = QVBoxLayout(tab)
        frame, content = card()
        field = self._path_field(content, caption, directory=directory)
        content.addWidget(label(description, "muted", True))
        content.addWidget(self._run_button(button_text, lambda: self._start_lab(module, function, field)),
                          0, Qt.AlignmentFlag.AlignLeft)
        tab_layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area(module, tab_layout)
        tabs.addTab(tab, title)

    def _lab_page(self) -> QWidget:
        page, layout = self._page(
            "DIGITAL FORENSICS INTELLIGENCE LAB", "Forensics lab",
            "A read-only workstation for incident investigation: evidence hashing, disk and memory images, "
            "metadata, timeline reconstruction, a hash-chained custody log and case reports. Evidence is never "
            "executed, mounted or modified; results are analyst aids, not a validated forensic suite.",
        )
        frame, content = card()
        content.addWidget(label("Examiner · recorded in every custody entry this page creates", "muted", True))
        self.lab_examiner = QLineEdit()
        self.lab_examiner.setMaxLength(100)
        self.lab_examiner.setPlaceholderText("Examiner name or ID")
        self.lab_examiner.setAccessibleName("Examiner name")
        content.addWidget(self.lab_examiner)
        layout.addWidget(frame)
        self.input_widgets.append(frame)
        tabs = QTabWidget()
        tabs.setAccessibleName("Forensics lab")
        self.lab_tabs = tabs

        evidence_tab = QWidget()
        evidence_layout = QVBoxLayout(evidence_tab)
        frame, content = card()
        self.lab_evidence_path = self._path_field(content, "Evidence file")
        content.addWidget(label("Records a SHA-256 baseline (up to 1 TiB) and a custody entry. Verification recomputes "
                                "the hash and compares it with the baseline in constant time.", "muted", True))
        row = QHBoxLayout()
        row.addWidget(self._run_button("Record SHA-256 baseline", self.start_evidence_acquisition))
        row.addStretch()
        content.addLayout(row)
        content.addWidget(label("Expected SHA-256 · filled in after a baseline, or paste a recorded value", "muted", True))
        self.lab_expected_hash = QLineEdit()
        self.lab_expected_hash.setMaxLength(80)
        self.lab_expected_hash.setFont(QFont("monospace", 10))
        self.lab_expected_hash.setAccessibleName("Expected SHA-256")
        content.addWidget(self.lab_expected_hash)
        content.addWidget(self._run_button("Verify against baseline", self.start_evidence_verification),
                          0, Qt.AlignmentFlag.AlignLeft)
        evidence_layout.addWidget(frame)
        self.input_widgets.append(frame)
        self._result_area("evidence", evidence_layout)
        tabs.addTab(evidence_tab, "Evidence integrity")

        self._lab_path_tab(tabs, "Disk image", "disk_image", "Raw disk image (dd/img/raw)",
                           "Parses MBR/GPT partition tables (with CRC32 checks) and identifies NTFS, FAT, exFAT, ext2/3/4, "
                           "XFS, Btrfs, HFS+, APFS, ISO 9660, LUKS, BitLocker and swap headers. E01/VMDK/qcow2 "
                           "containers are identified but must be converted to raw first.",
                           "Analyze disk image", forensic_lab.analyze_disk_image)
        self._lab_path_tab(tabs, "Memory", "memory", "Memory image (raw, LiME, ELF core, crash dump)",
                           "Identifies the image format and scans the first 1 GiB for URL, IPv4 and e-mail indicators, "
                           "selected review signals and private-key markers (offsets only). No process reconstruction.",
                           "Analyze memory image", forensic_lab.analyze_memory_image)
        self._lab_path_tab(tabs, "Metadata", "metadata", "Document or image file",
                           "Hashes the file and extracts filesystem times plus EXIF/GPS (JPEG, TIFF, PNG), PDF Info "
                           "and risk names, and Office/OpenDocument properties and macro indicators.",
                           "Extract metadata", forensic_lab.extract_metadata)
        self._lab_path_tab(tabs, "Timeline", "timeline", "Evidence directory (mount images read-only)",
                           "Builds a MACB timeline from metadata of up to 1,000 entries without opening files. "
                           "Symbolic links are skipped, not followed.",
                           "Build timeline", forensic_lab.build_timeline, directory=True)

        custody_tab = QWidget()
        custody_layout = QVBoxLayout(custody_tab)
        frame, content = card()
        content.addWidget(label("Chain of custody", "section"))
        content.addWidget(label("Tools above append entries automatically. Record transfers and observations here. "
                                "Entries are hash-chained and cannot be edited from the application.", "muted", True))
        row = QHBoxLayout()
        self.custody_action = QComboBox()
        for title, value in (("Note", "note"), ("Transfer", "transferred")):
            self.custody_action.addItem(title, value)
        self.custody_action.setAccessibleName("Custody action")
        self.custody_evidence = QLineEdit()
        self.custody_evidence.setMaxLength(1024)
        self.custody_evidence.setPlaceholderText("Evidence item, e.g. laptop disk image, bag 12")
        self.custody_evidence.setAccessibleName("Custody evidence description")
        row.addWidget(self.custody_action)
        row.addWidget(self.custody_evidence, 1)
        content.addLayout(row)
        self.custody_note = QLineEdit()
        self.custody_note.setMaxLength(2000)
        self.custody_note.setPlaceholderText("Note, e.g. transferred from A to B, sealed, stored in safe 3")
        self.custody_note.setAccessibleName("Custody note")
        content.addWidget(self.custody_note)
        # Two rows: with wide fonts, one row of Swedish labels does not fit the minimum window.
        actions = QGridLayout()
        add_button = QPushButton("Add custody entry")
        add_button.clicked.connect(self.add_custody_entry)
        verify_button = QPushButton("Verify chain")
        verify_button.clicked.connect(self.verify_custody)
        report_button = QPushButton("Generate case report…")
        report_button.setObjectName("primary")
        report_button.clicked.connect(self.generate_case_report)
        hypothesis_button = QPushButton("Prepare AI hypotheses")
        hypothesis_button.clicked.connect(self.prepare_hypotheses)
        for index, button in enumerate((add_button, verify_button, report_button, hypothesis_button)):
            actions.addWidget(button, index // 2, index % 2)
        actions.setColumnStretch(2, 1)
        content.addLayout(actions)
        custody_layout.addWidget(frame)
        self.input_widgets.append(frame)
        self.custody_status = label("No custody entries yet.", "muted", True)
        custody_layout.addWidget(self.custody_status)
        self.custody_table = record_table(7, "Chain of custody")
        self.custody_table.setHorizontalHeaderLabels(["#", "Time (UTC)", "Action", "Examiner", "Evidence", "SHA-256", "Note"])
        self.custody_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.custody_table.setAlternatingRowColors(True)
        header = self.custody_table.horizontalHeader()
        for column in range(7):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch if column in (4, 6)
                                        else QHeaderView.ResizeMode.ResizeToContents)
        self.custody_table.setMinimumHeight(260)
        custody_layout.addWidget(self.custody_table, 1)
        tabs.addTab(custody_tab, "Custody && report")
        layout.addWidget(tabs)
        return page

    def _start_lab(self, module: str, function: Callable, field: QLineEdit, *extra) -> None:
        if not self.lab_examiner.text().strip():
            show_message(self, "Examiner required", "Enter the examiner name; it is recorded in the chain of custody.")
            self.lab_examiner.setFocus()
            return
        if not field.text():
            show_message(self, "Choose an input", "Choose the evidence file or folder before starting.",
                         QMessageBox.Icon.Information)
            return
        self._start(module, function, (field.text(), *extra))

    def start_evidence_acquisition(self) -> None:
        self._start_lab("evidence", forensic_lab.acquire_evidence, self.lab_evidence_path)

    def start_evidence_verification(self) -> None:
        try:
            expected = forensic_lab.normalize_sha256(self.lab_expected_hash.text())
        except ValueError as exc:
            show_message(self, "Expected hash required", str(exc), QMessageBox.Icon.Information)
            return
        self._start_lab("evidence", forensic_lab.verify_evidence, self.lab_evidence_path, expected)

    def _record_custody(self, module: str, record: dict, saved: bool) -> Text | str:
        """Append the automatic custody entry for a saved lab result; report failures visibly.

        The entry itself is evidence data and stays in English whatever the interface language.
        """
        if module not in forensic_lab.LAB_MODULES:
            return ""
        if not saved:
            return Text(" Custody entry NOT recorded because the result was not saved.")
        result = record["result"]
        operation = result.get("operation")
        action = {"acquisition": "acquired", "verification": "verified"}.get(operation, "analyzed")
        if operation == "verification":
            note = ("SHA-256 matches baseline" if result.get("outcome") == "match"
                    else f"MISMATCH against expected {result.get('expected_sha256')}")
        else:
            note = f"{MODULE_NAMES.get(module, module)} result #{record['id']}"
        digest = result.get("sha256")
        try:
            self.store.add_custody_event(self.active_project, action, self.active_examiner or "unspecified",
                                         str(result.get("source_path", "unknown")),
                                         digest if isinstance(digest, str) and len(digest) == 64 else None,
                                         note, record["id"])
        except Exception as exc:
            LOGGER.exception("Could not record custody entry")
            show_message(self, "Custody entry not recorded", str(exc))
            return Text(" Custody entry NOT recorded.")
        return Text(" Custody entry recorded.")

    def refresh_custody(self) -> None:
        if not hasattr(self, "custody_table"):
            return
        events, problem = [], None
        try:
            project = self._project_name()
            if project:
                events = self.store.list_custody_events(project)
            else:
                problem = Text("Enter a project name to show its custody log.")
        except Exception as exc:
            LOGGER.exception("Could not read custody log")
            problem = Text("Could not read custody log: {error}", error=str(exc))
        self._show_records(self.custody_table, events, self._custody_cells)
        if problem is not None:
            self.custody_view = None
            self._set_text(self.custody_status, problem)
            return
        if self.custody_view == (project, events):
            return  # the same entries: a verdict from Verify chain still applies and must stay visible
        self.custody_view = (project, events)
        if events:
            self._set_text(self.custody_status, "Custody entries: {count} · run Verify chain to check integrity.",
                           count=Number(len(events)))
        else:
            self._set_text(self.custody_status, "No custody entries yet.")

    @staticmethod
    def _custody_cells(event: dict) -> tuple:
        digest = event["evidence_sha256"]  # as stored; in a damaged log any value can have another type
        return (event["sequence"], event["created_at"], tr(event["action"]), event["examiner"], event["evidence"],
                "—" if digest is None else str(digest)[:16] + "…", event["note"])

    def add_custody_entry(self) -> None:
        if self.worker is not None:
            return
        try:
            self.store.add_custody_event(self._project_name(), self.custody_action.currentData(),
                                         self.lab_examiner.text(), self.custody_evidence.text(),
                                         note=self.custody_note.text())
        except Exception as exc:
            show_message(self, "Could not add custody entry", str(exc))
            return
        self.custody_evidence.clear()
        self.custody_note.clear()
        self.refresh_custody()
        self._set_status("Custody entry added")

    def verify_custody(self) -> None:
        if self.worker is not None:
            return
        try:
            chain = self.store.verify_custody_chain(self._project_name())
        except Exception as exc:
            show_message(self, "Could not verify custody chain", str(exc))
            return
        self.refresh_custody()  # the table shows the entries the verdict is about
        if chain["valid"]:
            self._set_text(self.custody_status, "Chain VALID · entries: {count} · head hash {head}. "
                           "Record the head hash outside this computer.",
                           count=Number(chain["events"]), head=chain["head_hash"] or Text("none"))
        else:
            self._set_text(self.custody_status, "Chain INVALID · {problems}", problems=" ".join(chain["problems"]))
            show_message(self, "Custody chain invalid", "\n".join(chain["problems"]))

    def _case_material(self) -> tuple[str, list[dict], list[dict], dict, dict[str, int]]:
        project = self._project_name()
        records, omitted = self.store.case_records(project)
        custody = self.store.list_custody_events(project)
        return project, records, custody, self.store.verify_custody_chain(project), omitted

    def generate_case_report(self) -> None:
        if self.worker is not None:
            return
        examiner = self.lab_examiner.text().strip()
        if not examiner:
            show_message(self, "Examiner required", "Enter the examiner name before generating a report.")
            return
        try:
            project, records, custody, chain, omitted = self._case_material()
            report = forensic_lab.case_report(project, examiner, records, custody, chain, omitted)
        except Exception as exc:
            LOGGER.exception("Could not build case report")
            show_message(self, "Could not build case report", str(exc))
            return
        safe = "".join(char if char.isalnum() or char in "-_" else "-" for char in project)[:60] or "case"
        path, _ = QFileDialog.getSaveFileName(self, tr("Save case report"), f"case-report-{safe}.md", "Markdown (*.md)")
        if not path:
            return
        try:
            self.store.export_text_report(report, Path(path), protected_sources=self.store.source_paths(project))
        except Exception as exc:
            LOGGER.exception("Could not export case report")
            show_message(self, "Export failed", str(exc))
            return
        self._set_text(self.custody_status, "Case report saved · chain {state} · head hash {head}.",
                       state=Text("VALID" if chain["valid"] else "INVALID"), head=chain["head_hash"] or Text("none"))
        self._set_status("Report exported")

    def prepare_hypotheses(self) -> None:
        if self.worker is not None:
            return
        try:
            brief = forensic_lab.hypothesis_brief(*self._case_material())
        except Exception as exc:
            LOGGER.exception("Could not build hypothesis brief")
            show_message(self, "Could not prepare AI input", str(exc))
            return
        self.ai_consent.setChecked(False)
        self.ai_evidence.setPlainText(brief)
        self.ai_question.setPlainText(forensic_lab.HYPOTHESIS_QUESTION)
        self.navigation.setCurrentRow(9)
        self._set_status("Review AI input")

    def _intel_page(self) -> QWidget:
        page, layout = self._page(
            "PASSIVE OSINT / PUBLIC INFRASTRUCTURE", "Infrastructure intel",
            "Map domains, IP addresses, routed prefixes, AS numbers, organizations and certificates from allow-listed "
            "public sources, keep their history and explore the relations as a graph. Collection is one level deep, "
            "rate limited and bounded per run.",
        )
        frame, content = card()
        row = QHBoxLayout()
        column = QVBoxLayout()
        column.addWidget(label("Seed · domain, public IP address or AS number", "muted"))
        self.intel_seed = QLineEdit()
        self.intel_seed.setMaxLength(300)
        self.intel_seed.setPlaceholderText("example.com · 192.0.2.1 · AS64500")
        self.intel_seed.setAccessibleName("Intelligence seed")
        column.addWidget(self.intel_seed)
        row.addLayout(column, 3)
        column = QVBoxLayout()
        column.addWidget(label("DNS resolver", "muted"))
        self.intel_resolver = QLineEdit(intel.DEFAULT_RESOLVER)
        self.intel_resolver.setMaxLength(64)
        self.intel_resolver.setAccessibleName("DNS resolver address")
        column.addWidget(self.intel_resolver)
        row.addLayout(column, 1)
        content.addLayout(row)
        # A grid with labels of similar length in each column keeps the page within the minimum window width,
        # also with longer Swedish labels.
        sources = QGridLayout()
        sources.setHorizontalSpacing(18)
        sources.setVerticalSpacing(0)
        self.intel_sources: dict[str, QCheckBox] = {}
        for index, (key, title, tip) in enumerate((
            ("dns", "DNS", "A, AAAA, NS, MX, TXT, CAA, SOA, DMARC and PTR through the resolver above"),
            ("dnssec", "DNSSEC validation", "Validate the domain's records from the IANA root trust anchor; "
                                            "queries set DO and CD so CyberLab, not the resolver, decides"),
            ("ct", "Certificate Transparency", "crt.sh search for certificates naming the domain"),
            ("rdap", "RDAP", "Registration data from servers listed in IANA's RDAP bootstrap"),
            ("ripestat", "RIPEstat", "Announced prefixes for AS seeds"),
            ("cymru", "ASN (Team Cymru)", "IP-to-ASN and AS names through DNS TXT queries"),
            ("tls", "Live TLS handshake", "Connects to port 443 of the investigated host itself"),
        )):
            box = QCheckBox(title)
            box.setToolTip(tip)
            box.setChecked(key in intel.DEFAULT_SOURCES)
            self.intel_sources[key] = box
            sources.addWidget(box, index // 4, index % 4)
        sources.setColumnStretch(4, 1)
        content.addLayout(sources)
        content.addWidget(label("DNS queries go to the resolver above; RDAP, crt.sh and RIPEstat see the queried names. "
                                "Only the live TLS option contacts the investigated host.", "muted", True))
        actions = QHBoxLayout()
        actions.addWidget(self._run_button("Collect now", self.start_intel_collection))
        self.intel_interval = QComboBox()
        for title, minutes in WATCH_INTERVALS:
            self.intel_interval.addItem(title, minutes)
        self.intel_interval.setCurrentIndex(2)
        self.intel_interval.setAccessibleName("Watch interval")
        watch_button = QPushButton("Add to watchlist")
        watch_button.clicked.connect(self.add_intel_watch)
        actions.addWidget(self.intel_interval)
        actions.addWidget(watch_button)
        actions.addStretch()
        content.addLayout(actions)
        layout.addWidget(frame)
        self.input_widgets.append(frame)

        tabs = QTabWidget()
        tabs.setAccessibleName("Infrastructure intel")
        self.intel_tabs = tabs
        graph_tab = QWidget()
        graph_layout = QVBoxLayout(graph_tab)
        toolbar = QHBoxLayout()
        self.intel_search = QLineEdit()
        self.intel_search.setMaxLength(300)
        self.intel_search.setPlaceholderText("Focus on an entity, e.g. example.com or AS64500")
        self.intel_search.setAccessibleName("Graph focus")
        self.intel_search.returnPressed.connect(self.focus_intel_search)
        self.intel_depth = QSpinBox()
        self.intel_depth.setRange(1, 3)
        self.intel_depth.setValue(2)
        self.intel_depth.setPrefix("Depth ")
        self.intel_depth.setAccessibleName("Graph depth")
        focus_button = QPushButton("Focus")
        focus_button.clicked.connect(self.focus_intel_search)
        latest_button = QPushButton("Latest seeds")
        latest_button.clicked.connect(lambda: self.show_intel_graph(None))
        ai_button = QPushButton("Analyze relations with AI")
        ai_button.clicked.connect(self.prepare_intel_ai)
        toolbar.addWidget(self.intel_search, 1)
        for widget in (self.intel_depth, focus_button, latest_button):
            toolbar.addWidget(widget)
        graph_layout.addLayout(toolbar)
        export_row = QHBoxLayout()
        export_row.addWidget(label("Export", "muted"))
        self.intel_export_scope = QComboBox()
        self.intel_export_scope.addItem("Current view (with node positions)", "view")
        self.intel_export_scope.addItem("Whole project", "project")
        self.intel_export_scope.setAccessibleName("Graph export scope")
        export_button = QPushButton("Export graph…")
        export_button.setToolTip("GraphML for Gephi, yEd, Cytoscape or NetworkX; JSON with provenance and shared infrastructure")
        export_button.clicked.connect(self.export_intel_graph)
        export_row.addWidget(self.intel_export_scope)
        export_row.addWidget(export_button)
        export_row.addStretch()
        graph_layout.addLayout(export_row)
        legend = QHBoxLayout()
        colors = themes.graph_colors(self.theme)
        self.intel_legend: dict[str, QLabel] = {}
        for kind, color in colors["kinds"].items():
            swatch = label(f"● {kind}", fixed=True)  # entity kinds are data identifiers
            swatch.setStyleSheet(f"color: {color}; background: transparent;")
            self.intel_legend[kind] = swatch
            legend.addWidget(swatch)
        legend.addWidget(label("·  dashed = relation no longer observed  ·  double-click a node to focus", "muted", True), 1)
        legend.addStretch()
        graph_layout.addLayout(legend)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.intel_view = GraphView(colors)
        self.intel_view.setAccessibleName("Knowledge graph")
        self.intel_view.scene().selectionChanged.connect(self._intel_selection)
        splitter.addWidget(self.intel_view)
        self.intel_details = QPlainTextEdit()
        self.intel_details.setReadOnly(True)
        self.intel_details.setFont(QFont("monospace", 9))
        self.intel_details.setPlaceholderText("Select a node to view its sources, history and relations.")
        self.intel_details.setAccessibleName("Entity details")
        splitter.addWidget(self.intel_details)
        splitter.setSizes([640, 360])
        graph_layout.addWidget(splitter, 1)
        # The AI button is here and not in the toolbar, which would be wider than the minimum window in Swedish.
        shared = QHBoxLayout()
        shared.addWidget(label("Shared infrastructure", "section"))
        shared.addStretch()
        shared.addWidget(ai_button)
        graph_layout.addLayout(shared)
        self.intel_pivots = QPlainTextEdit()
        self.intel_pivots.setReadOnly(True)
        self.intel_pivots.setMaximumHeight(150)
        self.intel_pivots.setAccessibleName("Shared infrastructure")
        self.intel_pivots.setPlaceholderText("Infrastructure shared by two or more domains in the current view appears here.")
        graph_layout.addWidget(self.intel_pivots)
        tabs.addTab(graph_tab, "Knowledge graph")

        changes_tab = QWidget()
        changes_layout = QVBoxLayout(changes_tab)
        changes_layout.addWidget(label("Changes detected between collections: new or ended relations and changed source "
                                       "data. The first collection of an entity establishes its baseline.", "muted", True))
        self.intel_changes_table = record_table(5, "Changes")
        self.intel_changes_table.setHorizontalHeaderLabels(["Detected (UTC)", "Entity", "Source", "Change", "Detail"])
        self.intel_changes_table.setAlternatingRowColors(True)
        header = self.intel_changes_table.horizontalHeader()
        for column in range(5):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch if column == 4
                                        else QHeaderView.ResizeMode.ResizeToContents)
        self.intel_changes_table.setMinimumHeight(380)
        changes_layout.addWidget(self.intel_changes_table, 1)
        tabs.addTab(changes_tab, "Changes")

        watch_tab = QWidget()
        watch_layout = QVBoxLayout(watch_tab)
        self.intel_auto = QCheckBox("Collect due watchlist items automatically while CyberLab is open")
        self.intel_auto.setAccessibleName("Automatic watchlist collection")
        watch_layout.addWidget(self.intel_auto)
        self.intel_auto_problem = label("", "muted", True)
        self.intel_auto_problem.hide()
        watch_layout.addWidget(self.intel_auto_problem)
        watch_layout.addWidget(label("For collection while the app is closed, schedule `networkluki-cyberlab "
                                     "--intel-collect-due` with a systemd user timer or Task Scheduler. One item is "
                                     "collected at a time; failed runs wait for their next interval.", "muted", True))
        self.intel_watch_table = record_table(6, "Watchlist")
        self.intel_watch_table.setHorizontalHeaderLabels(["Seed", "Interval", "Sources", "Enabled", "Last run (UTC)", "Next run (UTC)"])
        self.intel_watch_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.intel_watch_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        header = self.intel_watch_table.horizontalHeader()
        for column in range(6):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch if column == 2
                                        else QHeaderView.ResizeMode.ResizeToContents)
        self.intel_watch_table.setMinimumHeight(260)
        watch_layout.addWidget(self.intel_watch_table, 1)
        watch_actions = QHBoxLayout()
        toggle = QPushButton("Enable / disable")
        toggle.clicked.connect(lambda: self._change_intel_watch("toggle"))
        remove = QPushButton("Remove")
        remove.clicked.connect(lambda: self._change_intel_watch("remove"))
        due = QPushButton("Collect next due item now")
        due.clicked.connect(lambda: self._intel_tick(force=True))
        for widget in (toggle, remove, due):
            watch_actions.addWidget(widget)
        watch_actions.addStretch()
        watch_layout.addLayout(watch_actions)
        tabs.addTab(watch_tab, "Watchlist")
        layout.addWidget(tabs)
        self._result_area("intel", layout)
        self.intel_timer = QTimer(self)
        self.intel_timer.setInterval(60_000)
        self.intel_timer.timeout.connect(self._intel_tick)
        self.intel_timer.start()
        return page

    def _intel_options(self) -> dict:
        return {"sources": [key for key, box in self.intel_sources.items() if box.isChecked()],
                "resolver": self.intel_resolver.text().strip()}

    def start_intel_collection(self) -> None:
        options = self._intel_options()
        try:
            intel.normalize_seed(self.intel_seed.text())
            intel.validate_resolver(options["resolver"])
            if not options["sources"]:
                raise ValueError("Select at least one source.")
        except ValueError as exc:
            show_message(self, "Check the seed and sources", str(exc), QMessageBox.Icon.Information)
            return
        self._start("intel", intel.collect, (self.intel_seed.text(), options))

    def _ingest_intel(self, collection: dict, unattended: bool) -> dict:
        """Merge a collection into the graph on the main thread; history keeps only the run summary."""
        watch = self.active_watch  # a dialog below lets _finished run, which clears it
        try:
            update = self.store.ingest_intel(self.active_project, collection)
            self.intel_focus = update.get("seed_entity_id")
        except Exception as exc:
            LOGGER.exception("Could not merge intelligence collection")
            update = {"error": str(exc)}
            self._report_failure("Graph not updated", str(exc), unattended)
        summary = intel.run_summary(collection, update)
        if watch is not None:
            summary["watchlist_item"] = watch["id"]
        return summary

    def add_intel_watch(self) -> None:
        if self.worker is not None:
            return
        options = self._intel_options()
        try:
            self.store.add_intel_watch(self._project_name(), self.intel_seed.text(),
                                       self.intel_interval.currentData(), options["sources"], options["resolver"])
        except Exception as exc:
            show_message(self, "Could not add watch", str(exc))
            return
        self.refresh_intel()
        self.intel_tabs.setCurrentIndex(2)
        self._set_status("Seed added to watchlist")

    def _change_intel_watch(self, action: str) -> None:
        watch = self._selected_record(self.intel_watch_table)
        if watch is None or self.worker is not None:
            return
        try:
            if action == "remove":
                self.store.update_intel_watch(watch["project"], watch["id"], remove=True)
            else:
                self.store.update_intel_watch(watch["project"], watch["id"], enabled=not watch["enabled"])
        except Exception as exc:
            show_message(self, "Could not update watchlist", str(exc))
            return
        self.refresh_intel()

    def _intel_tick(self, force: bool = False) -> None:
        if self.worker is not None or (not force and not self.intel_auto.isChecked()):
            return
        try:
            project = self._project_name()
            if not project and not force:
                return
            due = self.store.list_intel_watches(project, due_before=datetime.now(timezone.utc).isoformat())
        except Exception as exc:
            LOGGER.exception("Could not read watchlist")
            if force:
                show_message(self, "Could not read the watchlist", str(exc))
            return
        if not due:
            if force:
                self._set_status("No watchlist item is due")
            return
        watch = due[0]
        self._start("intel", intel.collect, (watch["value"], watch["options"]), project)
        if self.worker is not None:
            self.active_watch, self.unattended = watch, not force

    def refresh_intel(self, graph: bool = True) -> None:
        if not hasattr(self, "intel_view"):
            return
        changes, watches, problem = [], [], None
        try:
            if project := self._project_name():
                changes = self.store.intel_changes(project, limit=200)
                watches = self.store.list_intel_watches(project)
                # A damaged row fails here, where the page can say so, and not while the window is being built.
                for records, cells in ((changes, self._change_cells), (watches, self._watch_cells)):
                    for record in records:
                        cells(record)
        except Exception as exc:
            LOGGER.exception("Could not read intelligence data")
            problem = Text("Could not read intelligence data: {error}", error=str(exc))
            changes, watches, graph = [], [], False
        project = self.visible_project
        if not project or self.intel_graph_data.get("project") not in (None, project):
            self.intel_view.clear_graph()
            self.intel_graph_data = {"nodes": [], "edges": []}
            self._set_plain(self.intel_details, "")
            self._set_plain(self.intel_pivots, "")
        if problem is not None:
            self._set_plain(self.intel_pivots, problem)
        self._show_records(self.intel_changes_table, changes, self._change_cells)
        self._show_records(self.intel_watch_table, watches, self._watch_cells)
        if project and graph:
            self.show_intel_graph(self.intel_focus)

    @staticmethod
    def _change_cells(change: dict) -> tuple:
        detail = change["change"]
        kind = detail.get("type", "")
        text = (f"{detail.get('relation')} → {detail.get('other_kind')}:{detail.get('other_value')}"
                if kind.startswith("relation") else
                "; ".join([f"+ {v}" for v in detail.get("added", [])[:4]] + [f"− {v}" for v in detail.get("removed", [])[:4]]
                          + [f"~ {v}" for v in detail.get("changed", [])[:4]]))
        return (change["detected_at"][:19], f"{change['kind']}:{change['value']}", change["provenance"],
                tr(kind.replace("_", " ")), text)

    @staticmethod
    def _watch_cells(watch: dict) -> tuple:
        names = {minutes: title for title, minutes in WATCH_INTERVALS}
        minutes = watch["interval_minutes"]
        return (watch["value"], tr(names[minutes]) if minutes in names else tr("{minutes} min", minutes=minutes),
                ", ".join(watch["options"]["sources"]), tr("yes" if watch["enabled"] else "no"),
                (watch["last_run_at"] or "—")[:19], watch["next_run_at"][:19])

    def show_intel_graph(self, focus: int | None) -> None:
        try:
            project = self._project_name()
            graph = self.store.intel_graph(project, focus, depth=self.intel_depth.value(), limit=200)
        except Exception as exc:
            LOGGER.exception("Could not build graph")
            self._set_plain(self.intel_pivots, Text("Could not build graph: {error}", error=str(exc)))
            return
        self.intel_focus = focus
        self.intel_graph_data = {**graph, "project": project}
        self.intel_view.show_graph(graph, self.show_intel_graph)
        shared, truncated = intel.pivots(graph), bool(graph.get("truncated"))
        self._set_plain(self.intel_pivots, Lazy(lambda: self._pivot_text(shared, truncated)))
        if not graph["nodes"]:
            self._set_plain(self.intel_details, Text("No intelligence collected in this project yet."))

    @staticmethod
    def _pivot_text(shared: list[dict], truncated: bool) -> str:
        lines = [tr("[{strength}] {relation}: {pivot} — {count} domains ({domains})", strength=tr(item["strength"]),
                    relation=tr(item["relation"]), pivot=item["pivot"], count=Number(item["count"]),
                    domains=", ".join(item["domains"][:6]) + (", …" if item["count"] > 6 else ""))
                 for item in shared]
        text = "\n".join(lines) if lines else tr("No infrastructure shared by two or more domains in this view.")
        if truncated:
            text += "\n" + tr("View truncated at 200 entities; focus on an entity to explore further.")
        return text

    def focus_intel_search(self) -> None:
        try:
            found = self.store.intel_find(self._project_name(), self.intel_search.text())
        except Exception as exc:
            show_message(self, "Search failed", str(exc))
            return
        if found is None:
            self._set_status("No matching entity")
            return
        self.show_intel_graph(found)
        node = self.intel_view.nodes.get(found)
        if node is not None:
            node.setSelected(True)  # shows its details, which would otherwise need a mouse click

    def _intel_selection(self) -> None:
        try:
            entity_id = self.intel_view.selected_entity()
        except RuntimeError:  # the scene can emit selectionChanged while the view is being destroyed
            return
        if entity_id is None:
            return
        try:
            detail = self.store.intel_entity(self._project_name(), entity_id)
        except Exception as exc:
            self._set_plain(self.intel_details, Text("Could not load entity: {error}", error=str(exc)))
            return
        self._set_plain(self.intel_details, Lazy(lambda: self._entity_text(detail)))

    @staticmethod
    def _entity_text(detail: dict) -> str:
        lines = [f"{detail['kind'].upper()}  {detail['value']}",
                 tr("first seen {first}  ·  last seen {last}", first=detail["first_seen"][:19],
                    last=detail["last_seen"][:19])]
        validation = detail["snapshots"].get("dns", {}).get("payload", {}).get("dnssec")
        if validation:
            lines.append(f"DNSSEC {validation['status'].upper()} · zone {validation.get('zone', '?')}"
                         + (f" · {validation['reason']}" if validation.get("reason") else ""))
            bad = [f"{name}: {item.get('reason', '')}" for name, item in sorted(validation.get("rrsets", {}).items())
                   if item.get("status") in ("bogus", "indeterminate")]
            lines += [f"  ! {line}" for line in bad[:8]]
        lines.append("")
        for provenance, snapshot in sorted(detail["snapshots"].items()):
            lines.append(tr("[{provenance}] collected {collected}, unchanged until {confirmed}, versions: {versions}",
                            provenance=provenance, collected=snapshot["collected_at"][:19],
                            confirmed=snapshot["confirmed_at"][:19], versions=snapshot["versions"]))
            lines += ["  " + line for line in json.dumps(snapshot["payload"], ensure_ascii=False, indent=1).splitlines()[:60]]
        lines += ["", tr("RELATIONS")]
        for relation in detail["relations"][:80]:
            arrow = "→" if relation["direction"] == "out" else "←"
            ended = "  " + tr("ENDED {time}", time=relation["ended_at"][:10]) if relation["ended_at"] else ""
            lines.append(f"  {arrow} {relation['relation']} {relation['other_kind']}:{relation['other_value']} "
                         f"[{relation['provenance']}, {relation['first_seen'][:10]}..{relation['last_seen'][:10]}]{ended}")
        if detail["changes"]:
            lines += ["", tr("CHANGES")]
            lines += [f"  {change['detected_at'][:19]} [{change['provenance']}] "
                      + tr(change["change"].get("type", "").replace("_", " ")) for change in detail["changes"][:30]]
        return "\n".join(lines)

    def export_intel_graph(self) -> None:
        if self.worker is not None:
            return
        scope = self.intel_export_scope.currentData()
        try:
            project = self._project_name()
            if scope == "view":
                graph, positions = self.intel_graph_data, {
                    node_id: (item.pos().x(), item.pos().y()) for node_id, item in self.intel_view.nodes.items()}
            else:
                graph, positions = self.store.intel_export(project), None
        except Exception as exc:
            show_message(self, "Could not read the graph", str(exc))
            return
        if not graph.get("nodes"):
            show_message(self, "Nothing to export", "Collect a seed or show a graph before exporting.",
                         QMessageBox.Icon.Information)
            return
        safe = "".join(char if char.isalnum() or char in "-_" else "-" for char in project)[:60] or "project"
        path, selected = QFileDialog.getSaveFileName(self, tr("Export graph"), f"intel-{safe}-{scope}.graphml",
                                                     "GraphML (*.graphml);;JSON (*.json)")
        if not path:
            return
        as_json = path.lower().endswith(".json") or (selected.startswith("JSON") and not path.lower().endswith(".graphml"))
        suffix = ".json" if as_json else ".graphml"
        if not path.lower().endswith(suffix):
            path += suffix
            # The dialog confirmed overwriting the name it returned, not the name with the added suffix.
            if Path(path).exists() and QMessageBox.question(
                    self, tr("Replace file?"),
                    literal_text(tr("{name} already exists. Replace it?", name=Path(path).name))) \
                    != QMessageBox.StandardButton.Yes:
                return
        try:
            render = intel.graph_to_json if as_json else intel.graph_to_graphml
            self.store.export_text_report(render(project, graph, scope, positions), Path(path),
                                          max_bytes=MAX_GRAPH_EXPORT_BYTES,
                                          protected_sources=self.store.source_paths(project))
        except Exception as exc:
            LOGGER.exception("Could not export graph")
            show_message(self, "Export failed", str(exc))
            return
        self._set_status("Exported · entities: {entities} · relations: {relations}",
                         entities=Number(len(graph["nodes"])), relations=Number(len(graph["edges"])))

    def prepare_intel_ai(self) -> None:
        if self.worker is not None:
            return
        graph = self.intel_graph_data
        if not graph.get("nodes"):
            show_message(self, "No graph", "Collect a seed or focus on an entity before asking for an analysis.",
                         QMessageBox.Icon.Information)
            return
        try:
            project = self._project_name()
            changes = self.store.intel_changes(project, limit=100)
        except Exception as exc:
            show_message(self, "Could not prepare AI input", str(exc))
            return
        node_ids = {node["id"] for node in graph["nodes"]}
        brief = intel.relationship_brief(project, graph, intel.pivots(graph),
                                         [change for change in changes if change["entity_id"] in node_ids])
        self.ai_consent.setChecked(False)
        self.ai_evidence.setPlainText(brief)
        self.ai_question.setPlainText(intel.RELATIONSHIP_QUESTION)
        self.navigation.setCurrentRow(9)
        self._set_status("Review AI input")

    def _project_name(self) -> str:
        """Return the name the open project is stored under; every lookup, comparison and saved record uses it.

        The header can differ from it: it keeps what is typed or pasted, such as a no-break space, until the editing
        ends. Rewriting it earlier would make a name that 0.3.0 stored with such characters impossible to type.
        """
        if not self.project_known:  # the lookup failed when the header changed; raises if it fails again
            self.visible_project = self.store.project_name(self.visible_project, check=_text)
            self.project_known = True
        return self.visible_project

    def _show_project_name(self) -> None:
        """Replace the typed name in the header with the stored one, keeping the cursor where it was."""
        field, stored = self.project, self.visible_project
        if field.text() == stored:
            return
        typed = field.text().strip()
        field.setSelection(0, field.cursorPosition())
        before = field.selectedText().lstrip()
        if stored != typed:
            before = _plain_name(before).lstrip()
        field.setText(stored)
        field.setCursorPosition(len(before.encode("utf-16-le", "surrogatepass")) // 2)  # Qt counts UTF-16 units

    def _project_edited(self) -> None:
        self.refresh_history()
        # A job that locks the field, or a switch to another window and back, does not end the editing.
        if self.project.isEnabled() and (self.project.hasFocus() or self.focusWidget() is not self.project):
            self._show_project_name()

    def _focus_moved(self, old: QWidget | None, _new: QWidget | None) -> None:
        # Qt reports the end of the editing only once per change, and a switch to another window can have used that up.
        if old is self.project and self.project.isEnabled() and self.focusWidget() is not self.project:
            self._show_project_name()

    def _project_changed(self, text: str) -> None:
        project, self.project_known = text.strip(), True
        if project:
            try:
                project = self.store.project_name(project, check=_text)
            except Exception:  # each page looks the name up again and shows why it cannot be read
                self.project_known = False
        if project == self.visible_project:
            return
        self.visible_project = project
        self.last_records.clear()
        for module, view in self.result_views.items():
            self._show_output(view, "")
            self._set_text(self.result_summaries[module], "No analysis has been run in this project view.")
            self.export_buttons[module].setEnabled(False)
        for field in self.context_fields:
            field.clear()
        self.json_input.clear()
        self.diff_before.clear()
        self.diff_after.clear()
        self.copy_utility.setEnabled(False)
        for button in self.explain_buttons.values():
            button.setEnabled(False)
        self.task_title.clear()
        self.task_due.clear()
        self.ai_evidence.clear()
        self.ai_question.clear()
        self.ai_consent.setChecked(False)
        self.network_authorized.setChecked(False)
        self.web_authorized.setChecked(False)
        self.lab_expected_hash.clear()
        self.custody_evidence.clear()
        self.custody_note.clear()
        self.intel_seed.clear()
        self.intel_focus = None
        self.intel_auto_problem.hide()
        self.refresh_history()

    def add_task(self) -> None:
        if self.worker is not None:
            return
        try:
            self.store.add_task(self._project_name(), self.task_title.text(),
                                self.task_category.currentData(), self.task_due.text().strip() or None)
        except Exception as exc:
            show_message(self, "Could not add task", str(exc))
            return
        self.task_title.clear()
        self.task_due.clear()
        self.refresh_tasks()
        self._set_status("Task added")

    def refresh_tasks(self) -> None:
        if not hasattr(self, "tasks"):
            return
        records: list[dict] = []
        try:
            if project := self._project_name():
                counts = self.store.task_counts(project)
                records = self.store.list_tasks(project)
        except Exception as exc:
            LOGGER.exception("Could not read tasks")
            self._set_text(self.task_summary, "Could not read tasks: {error}", error=str(exc))
            self._set_text(self.workspace_task_summary, "Tasks could not be loaded.")
        else:
            if not project:
                self._set_text(self.task_summary, "Enter a project name to show its tasks.")
                self._set_text(self.workspace_task_summary, "Choose a project to view its task summary.")
            else:
                summary = Text("Open: {open} · Done: {done} · Overdue: {overdue}", open=Number(counts["open"]),
                               done=Number(counts["done"]), overdue=Number(counts["overdue"]))
                self._set_text(self.task_summary, summary)
                self._set_text(self.workspace_task_summary, "Project tasks · {summary}", summary=summary)
        self._show_records(self.tasks, records, self._task_cells)
        self._select_task()

    @staticmethod
    def _task_cells(task: dict) -> tuple:
        return (task["title"], tr(TASK_CATEGORY_NAMES[task["category"]]), task.get("due_date") or "—",
                tr(TASK_STATUS_NAMES[task["status"]]))

    def _select_task(self) -> None:
        self.task_record = self._selected_record(self.tasks)
        self.task_toggle.setEnabled(self.task_record is not None and self.worker is None)
        if self.task_record is None:
            self._set_text(self.task_evidence, "Select a task to view its evidence reference. Showing up to 200 tasks.")
            return
        self._set_text(self.task_toggle, "Reopen task" if self.task_record["status"] == "done" else "Mark done")
        source = self.task_record.get("source_record_id")
        if source:
            self._set_text(self.task_evidence, "Linked evidence: history result #{source}. The task records follow-up "
                           "work; it does not apply changes.", source=source)
        else:
            self._set_text(self.task_evidence, "This task has no linked evidence record.")

    def toggle_task(self) -> None:
        if self.worker is not None or self.task_record is None:
            return
        try:
            state = "open" if self.task_record["status"] == "done" else "done"
            self.store.set_task_status(self._project_name(), self.task_record["id"], state)
        except Exception as exc:
            show_message(self, "Could not update task", str(exc))
            return
        self.refresh_tasks()

    def _history_selection(self, problem: str) -> dict | None:
        """Return the selected History record for an action on the open project, or None while there is none."""
        record = self.history_record
        if self.worker is not None or record is None:
            return None
        if record.get("project") != self.visible_project:
            show_message(self, problem, "The selected result belongs to another project. Select it again in History.")
            return None
        return record

    def create_review_task(self) -> None:
        record = self._history_selection("Could not create review task")
        if record is None:
            return
        module = record.get("module", "")
        category = "server" if module in ("network", "web", "system", "logs") else "development" if module in ("project", "source", "binary", "code_review") else "daily"
        # Stored task titles are data and stay in English, like other stored records.
        title = f"Review {MODULE_NAMES.get(module, module)} result #{record['id']}"
        try:
            self.store.add_task(record["project"], title, category, source_record_id=record["id"])
        except Exception as exc:
            show_message(self, "Could not create review task", str(exc))
            return
        self.refresh_tasks()
        self.navigation.setCurrentRow(6)
        self._set_status("Review task added")

    def start_system_snapshot(self) -> None:
        self._start("system", operations.collect_system_snapshot, ())

    def _start_path_job(self, module: str, function: Callable, field: QLineEdit) -> None:
        if not field.text():
            show_message(self, "Choose an input", "Choose the local file or folder before starting.", QMessageBox.Icon.Information)
            return
        self._start(module, function, (field.text(),))

    def start_snapshot_import(self) -> None:
        self._start_path_job("system", operations.import_system_snapshot, self.snapshot_path)

    def start_log_review(self) -> None:
        self._start_path_job("logs", operations.analyze_log, self.log_path)

    def start_project_inspection(self) -> None:
        self._start_path_job("project", development.inspect_project, self.development_path)

    def start_source_review(self) -> None:
        self._start_path_job("source", development.inspect_source, self.source_path)

    def _invalidate_ai_consent(self, *_args) -> None:
        self.ai_consent.setChecked(False)

    def _ai_endpoint_changed(self) -> None:
        self._invalidate_ai_consent()
        self.ai_model.clear()
        self._set_text(self.ai_model_status, "Endpoint changed. Load its models explicitly before generating an explanation.")

    def _ai_text_changed(self) -> None:
        self._invalidate_ai_consent()
        question_size = len(self.ai_question.toPlainText())
        try:
            evidence_size = len(self.ai_evidence.toPlainText().encode("utf-8"))
        except UnicodeEncodeError:
            self._set_text(self.ai_budget, "Evidence contains invalid Unicode text. Remove or replace it before sending.")
            return
        self._show_ai_budget(question_size, evidence_size)

    def _show_ai_budget(self, question_size: int, evidence_size: int) -> None:
        self._set_text(self.ai_budget, "Question: {question} / {question_limit} characters · "
                       "Evidence: {evidence} / {evidence_limit} UTF-8 bytes",
                       question=Number(question_size), question_limit=Number(ai.MAX_QUESTION_CHARS),
                       evidence=Number(evidence_size), evidence_limit=Number(ai.MAX_EVIDENCE_BYTES))

    def use_history_in_ai(self) -> None:
        record = self._history_selection("Could not prepare AI input")
        if record is None:
            return
        self.ai_consent.setChecked(False)
        evidence = json.dumps(record, ensure_ascii=False, indent=2)
        if len(evidence.encode("utf-8")) > 24000:
            self.ai_evidence.clear()
            show_message(self, "Choose a smaller excerpt", "This result exceeds the AI evidence limit. Copy a relevant excerpt from History into the evidence preview and review it before sending.", QMessageBox.Icon.Information)
            return
        self.ai_evidence.setPlainText(evidence)
        self.ai_question.setPlainText("Explain these observations, distinguish facts from hypotheses, and suggest what I should verify next.")
        self.navigation.setCurrentRow(9)
        self._set_status("Review AI input")

    def load_ai_models(self) -> None:
        self.ai_consent.setChecked(False)
        self.ai_model.clear()
        self._start("models", ai.list_models, (self.ai_endpoint.text().strip(),))

    def start_ai_explanation(self) -> None:
        if not self.ai_consent.isChecked():
            show_message(self, "Review required", "Review the evidence and confirm that Ollama cloud features are disabled before sending.", QMessageBox.Icon.Information)
            return
        if not self.ai_model.currentText():
            show_message(self, "Choose an installed model", "Load and select an installed local Ollama model first.", QMessageBox.Icon.Information)
            return
        self._start("assistant", ai.explain_evidence, (self.ai_endpoint.text().strip(), self.ai_model.currentText(),
                                                      self.ai_question.toPlainText(), self.ai_evidence.toPlainText()))
        self.ai_consent.setChecked(False)

    def _navigate(self, index: int) -> None:
        if hasattr(self, "pages") and index >= 0:
            self.pages.setCurrentIndex(index)
            if index in (0, 5):
                self.refresh_history()
            elif index == 6:
                self.refresh_tasks()
            elif index == LAB_PAGE:
                self.refresh_custody()
            elif index == INTEL_PAGE:
                self.refresh_intel()

    def choose_file(self, field: QLineEdit) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Choose a file for read-only analysis"))
        if path:
            field.setText(path)

    def start_network(self) -> None:
        if not self.network_authorized.isChecked():
            show_message(self, "Confirm target", "Confirm that you are authorized to check the selected IP address and ports.")
            return
        self._start("network", tcp_scan, (self.network_target.text().strip(), self.network_ports.text().strip()))

    def start_web(self) -> None:
        if not self.web_authorized.isChecked():
            show_message(self, "Confirm target", "Confirm that you are authorized to check the specified web target.")
            return
        self._start("web", web_probe, (self.web_url.text().strip(),))

    def start_file(self, module: str, path: str) -> None:
        if not path:
            show_message(self, "Choose a file", "Choose a local file before starting the analysis.", QMessageBox.Icon.Information)
            return
        self._start(module, inspect_binary if module == "binary" else analyze_file, (path,))

    def start_code_review(self) -> None:
        if not self.code_path.text():
            show_message(self, "Choose Python source", "Choose a Python source file before starting the review.")
            return
        self._start("code_review", review_python, (self.code_path.text(),))

    def start_json(self) -> None:
        self._start("utilities", format_json, (self.json_input.toPlainText(),))

    def start_diff(self) -> None:
        self._start("utilities", compare_text, (self.diff_before.toPlainText(), self.diff_after.toPlainText()))

    def prepare_assistant(self, record: dict | None) -> None:
        if self.worker is not None or record is None or record.get("module") == "assistant":
            return
        evidence = json.dumps(record, ensure_ascii=False, indent=2)
        if len(evidence.encode("utf-8")) > 24000:
            show_message(self, "Choose a smaller excerpt",
                         "This result exceeds the AI evidence limit. Copy a relevant excerpt into the AI evidence preview.",
                         QMessageBox.Icon.Information)
            return
        self.ai_consent.setChecked(False)
        self.ai_evidence.setPlainText(evidence)
        self.ai_question.setPlainText(
            "Explain these observations, distinguish facts from hypotheses, and suggest what I should verify next."
        )
        self.navigation.setCurrentRow(9)
        self._set_status("Review AI input")

    def copy_utility_output(self) -> None:
        record = self.last_records.get("utilities")
        if record is None:
            return
        result = record["result"]
        output = result.get("formatted", result.get("diff", ""))
        if isinstance(output, str):
            QApplication.clipboard().setText(output)
            self._set_status("Copied")

    def _start(self, module: str, function: Callable, arguments: tuple, project: str | None = None) -> None:
        """Start a job in the open project; a watchlist run passes the project its item was read from.

        The timer can start such a run while a name is being typed, so it leaves the header as it is.
        """
        if self.worker is not None:
            return
        if project is None:
            try:
                project = self._project_name()
            except Exception as exc:
                LOGGER.exception("Could not look up the project")
                show_message(self, "Could not open the project", str(exc))
                self.project.setFocus()
                return
            if not project:
                show_message(self, "Project name required", "Enter a project name before starting the analysis.")
                self.project.setFocus()
                return
            self._show_project_name()
        self.active_module = module
        self.active_project = project
        self.unattended, self.unattended_problem = False, None
        self.active_examiner = self.lab_examiner.text().strip()
        if module == "models":
            self._set_text(self.ai_model_status, "Loading the selected Ollama service's models…")
        else:
            self._set_text(self.result_summaries[module], "Analysis in progress…")
            self._show_output(self.result_views[module], "")
            self.last_records.pop(module, None)
            self.export_buttons[module].setEnabled(False)
            if module == "utilities":
                self.copy_utility.setEnabled(False)
        self._set_busy(True)
        self.worker = Job(function, arguments, self)
        self.worker.succeeded.connect(self._completed)
        self.worker.failed.connect(self._failed)
        self.worker.finished.connect(self._finished)
        self.worker.start()

    def _set_busy(self, busy: bool) -> None:
        """Lock the inputs during a job, and give the keyboard focus back to where it was afterwards."""
        focused = self.focusWidget()
        if busy:
            self.focus_before_job = focused
        self.project.setEnabled(not busy)
        for widget in self.input_widgets:
            widget.setEnabled(not busy)
        self.task_toggle.setEnabled(not busy and self.task_record is not None)
        for module, button in self.explain_buttons.items():
            button.setEnabled(not busy and module in self.last_records)
        self.history_ai.setEnabled(
            not busy and self.history_record is not None and self.history_record.get("module") != "assistant"
        )
        self.history_task.setEnabled(not busy and self.history_record is not None)
        self.cancel_button.setEnabled(busy)
        moved = self.focusWidget()
        if moved is not None and moved is not focused:
            # Disabling a focused widget moves focus to its neighbour, where typed text would act on another control.
            moved.clearFocus()
        target = self.focus_before_job
        if not busy and target is not None and self.focusWidget() is None and target.isVisible() and target.isEnabled():
            target.setFocus()
        self._set_status("Working…" if busy else "Ready")

    def cancel_job(self) -> None:
        if self.worker is not None:
            self.worker.cancel_event.set()
            self.cancel_button.clearFocus()
            self.cancel_button.setEnabled(False)
            self._set_status("Cancelling…")

    def _report_failure(self, title: str, text: str, unattended: bool) -> None:
        """Report a failed step of a job: in a dialog, or without one for a run that the watchlist timer started.

        Nobody may be there to close a dialog, and the timer keeps firing in its event loop, so later runs would
        stack more dialogs on top. Unattended problems are shown in the header, the summary and the Watchlist tab.
        """
        if not unattended:
            show_message(self, title, text)
            return
        self.unattended_problem = Text("{problem}: {error}", problem=Text(title), error=Text(text))
        seed = self.active_watch["value"] if self.active_watch is not None else ""
        self._set_text(self.intel_auto_problem, "Latest automatic collection problem · {time} UTC · {seed} · {problem}",
                       time=datetime.now(timezone.utc).isoformat(sep=" ")[:19], seed=seed,
                       problem=self.unattended_problem)
        self.intel_auto_problem.show()

    def _completed(self, result: dict) -> None:
        module, unattended = self.active_module, self.unattended
        if module == "models":
            self.ai_model.clear()
            self.ai_model.addItems(result["models"])
            self._set_text(self.ai_model_status, "Models available: {count}. Select a downloaded local model; "
                           "no evidence was sent.", count=Number(len(result["models"])))
            self.ai_consent.setChecked(False)
            return
        if module == "intel":
            result = self._ingest_intel(result, unattended)
        record = {"project": self.active_project, "module": module, "result": result}
        saved = False
        try:
            record_id = self.store.add_result(self.active_project, module, result)
            record = next((item for item in self.store.list_results(self.active_project)
                           if item["id"] == record_id), {**record, "id": record_id})
            saved = True
        except Exception as exc:
            LOGGER.exception("Could not save analysis")
            self._report_failure("Could not save the result", str(exc), unattended)
        # Record custody before the project-view guard so a saved lab result always gets its entry.
        note = self._record_custody(module, record, saved)
        if unattended and self.unattended_problem is not None:
            note = Text(" {problem}", problem=self.unattended_problem)
        # The UI normally locks the project field during a job. Still guard
        # programmatic changes so a completed result cannot cross project views.
        if self.visible_project != self.active_project:
            self.refresh_history()
            return
        self.last_records[module] = record
        if module == "assistant":
            self._show_output(self.result_views[module], str(result.get("response", "")))
            self._set_text(self.result_summaries[module],
                           "Unverified AI draft · check its claims against the original evidence. {saved}",
                           saved=Text("Saved to project {project}.", project=self.active_project) if saved
                           else Text("Not saved; export it to keep a copy."))
        elif module == "utilities":
            output = str(result.get("formatted", result.get("diff", "")))
            if not output and result.get("changed") is False:
                self._set_plain(self.result_views[module], Text("No differences."))
            else:
                self._show_output(self.result_views[module], output)
            self.copy_utility.setEnabled(bool(output))
            if saved:
                self._set_text(self.result_summaries[module], "Complete · saved to project {project}.",
                               project=self.active_project)
            else:
                self._set_text(self.result_summaries[module],
                               "Complete · this result is only available in this window. Export it to keep a copy.")
        else:
            # The saved copy shows undecodable file names escaped, as History and exports do.
            self._show_output(self.result_views[module], json.dumps(record["result"], ensure_ascii=False, indent=2))
            qualifier = Text("Review required" if module == "code_review" and result.get("findings") else "Complete")
            if module == "evidence" and result.get("outcome") == "mismatch":
                qualifier = Text("HASH MISMATCH")
            if module == "intel" and (result.get("dnssec") or {}).get("status") in ("bogus", "indeterminate"):
                qualifier = Text("DNSSEC {status} for {domain}", status=result["dnssec"]["status"].upper(),
                                 domain=result["dnssec"]["domain"])
            if module == "intel" and not note and (skipped := result["graph_update"].get("skipped_total")):
                note = Text(" Values not stored: {count} · listed under graph_update.skipped.", count=Number(skipped))
            if saved:
                self._set_text(self.result_summaries[module], "{qualifier} · saved to project {project}.{custody}",
                               qualifier=qualifier, project=self.active_project, custody=note)
            else:
                self._set_text(self.result_summaries[module], "{qualifier} · this result is only available in this "
                               "window. Export it to keep a copy.{custody}", qualifier=qualifier, custody=note)
            if module == "evidence" and result.get("operation") == "acquisition":
                self.lab_expected_hash.setText(str(result.get("sha256", "")))
            if module == "evidence" and result.get("outcome") == "mismatch":
                show_message(self, "Evidence hash mismatch",
                             "The recomputed SHA-256 does not match the expected baseline. Preserve both copies "
                             "and investigate before relying on this evidence.")
        self.export_buttons[module].setEnabled(True)
        if self.worker is None and module in self.explain_buttons:
            # An error dialog above lets _finished run before the record exists, which leaves the button disabled.
            self.explain_buttons[module].setEnabled(True)
        self.refresh_history()

    def _failed(self, message: str) -> None:
        cancelled = bool(self.worker and self.worker.cancel_event.is_set()) or message == "Operation cancelled"
        if self.active_module == "models":
            if cancelled:
                self._set_text(self.ai_model_status, "Model lookup cancelled.")
            else:
                self._set_text(self.ai_model_status, "Could not load models: {error}", error=message)
        elif self.visible_project == self.active_project:
            self._set_text(self.result_summaries[self.active_module],
                           "Cancelled · no result was saved." if cancelled else "The analysis could not be completed.")
            view = self.result_views[self.active_module]
            if cancelled:
                self._set_plain(view, Text("Operation cancelled"))
            else:
                self._show_output(view, message)
        if not cancelled and not self.close_pending:
            self._report_failure("Could not complete the analysis", message, self.unattended)

    def _finished(self) -> None:
        worker = self.worker
        self.worker = None
        watch, self.active_watch = self.active_watch, None
        if watch is not None:
            # Advance the schedule even after a failure, so a broken source is not retried every minute.
            try:
                self.store.update_intel_watch(watch["project"], watch["id"], ran_at=datetime.now(timezone.utc))
            except Exception:
                LOGGER.exception("Could not update watchlist schedule")
            self.refresh_intel(graph=False)  # _completed filled the table before the schedule advanced
        if worker is not None:
            worker.deleteLater()
        self._set_busy(False)
        if self.unattended_problem is not None:
            self._set_status("Automatic collection: {problem}", problem=self.unattended_problem)
        if self.close_pending:
            self.close()

    def refresh_history(self) -> None:
        self._refresh_project_views(graph=self.pages.currentIndex() == INTEL_PAGE if hasattr(self, "pages") else False)

    def _refresh_project_views(self, graph: bool) -> None:
        if not hasattr(self, "history"):
            return
        self.refresh_tasks()
        self.refresh_custody()
        self.refresh_intel(graph=graph)
        try:
            project = self._project_name()
            records = self.store.list_results(project, limit=200) if project else []
        except Exception as exc:
            LOGGER.exception("Could not read history")
            self._show_history([])
            self._set_status("Read error")
            self._set_text(self.history_count, "Could not read history: {error}", error=str(exc))
            return
        self._show_history(records)
        if project:
            self._set_text(self.history_count, "Results: {count} · {project}", count=Number(len(records)), project=project)
        else:
            self._set_text(self.history_count, "Enter a project name to show its history.")
        # Each group counts only what its caption names; every other result is part of the total alone.
        self.stat_results.setText(str(len(records)))
        self.stat_network.setText(str(sum(item.get("module") in ("network", "web") for item in records)))
        self.stat_files.setText(str(sum(item.get("module") in ("forensics", "binary", *forensic_lab.LAB_MODULES)
                                        for item in records)))

    def _show_history(self, records: list[dict]) -> None:
        self._show_records(self.history, records, self._history_cells)
        self._select_history()

    @staticmethod
    def _history_cells(record: dict) -> tuple:
        result, module = record.get("result", {}), str(record.get("module", ""))
        target = result.get("target") or result.get("url") or result.get("source_path") or result.get("path") or result.get("name") or result.get("hostname") or "—"
        return (record.get("created_at", ""), tr(MODULE_NAMES[module]) if module in MODULE_NAMES else module,
                target, record.get("id", ""))

    def _select_history(self) -> None:
        shown, self.history_record = self.history_record, self._selected_record(self.history)
        self.history_export.setEnabled(self.history_record is not None)
        self.history_ai.setEnabled(self.history_record is not None and self.worker is None
                                   and self.history_record.get("module") != "assistant")
        self.history_task.setEnabled(self.history_record is not None and self.worker is None)
        if self.history_record != shown:  # a refresh keeps the reading position in the same record
            self.history_preview.setPlainText(json.dumps(self.history_record, ensure_ascii=False, indent=2) if self.history_record else "")

    def export_record(self, record: dict | None) -> None:
        if record is None:
            return
        filename = f"cyberlab-result-{record.get('id', 'unsaved')}.json"
        path, _ = QFileDialog.getSaveFileName(self, tr("Export result"), filename, "JSON (*.json)")
        if not path:
            return
        try:
            try:
                sources = self.store.source_paths(record["project"])
            except Exception:
                if "id" in record:
                    raise
                sources = []  # a result that could not be saved must stay exportable while the database is unavailable
            self.store.export_result(record, Path(path), sources)
        except Exception as exc:
            LOGGER.exception("Could not export result")
            show_message(self, "Export failed", str(exc))
            return
        self._set_status("Exported")

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.worker is not None:
            self.close_pending = True
            self.cancel_job()
            self._set_status("Cancelling before closing…")
            event.ignore()
            return
        event.accept()


def configure_application(app: QApplication) -> None:
    """Apply the widget style and font the desktop application uses on every platform."""
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))


def launch() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("NetworkLuki CyberLab")
    app.setOrganizationName("NetworkLuki")
    configure_application(app)
    try:
        window = MainWindow()
    except Exception as exc:
        LOGGER.exception("Could not initialize application")
        show_message(None, "Could not start CyberLab", str(exc) or type(exc).__name__, QMessageBox.Icon.Critical)
        return 1
    window.show()
    return app.exec()
