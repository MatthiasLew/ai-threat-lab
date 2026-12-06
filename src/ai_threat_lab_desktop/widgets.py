"""Dark theme and visual primitives for the desktop client."""

import sys

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPalette, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QLabel,
    QPushButton,
    QStyle,
    QStyleOptionComboBox,
    QVBoxLayout,
)

BG = "#151619"
PANEL = "#1c1d21"
FIELD = "#18191c"
LINE = "#32343b"
TEXT = "#e6e7ea"
MUTED = "#a7aab2"
ACCENT = "#bdc8d4"
WARN = "#d1b695"
ERROR = "#d9a8a6"


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    palette = QPalette()
    for role, color in {
        "Window": BG, "WindowText": TEXT, "Base": FIELD, "AlternateBase": "#202126",
        "Text": TEXT, "Button": PANEL, "ButtonText": TEXT, "Highlight": "#465366",
        "HighlightedText": TEXT, "PlaceholderText": MUTED, "ToolTipBase": PANEL,
        "ToolTipText": TEXT,
    }.items():
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(f"""
        QWidget {{ color: {TEXT}; }}
        QMainWindow, QDialog, QFileDialog, QScrollArea {{ background: {BG}; }}
        QFrame#rail {{ background: #101114; border-right: 1px solid #27292e; }}
        QFrame#topbar {{ background: {BG}; border-bottom: 1px solid #2a2b31; }}
        QFrame#panel {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 12px; }}
        QFrame#emblem {{ background: #25282e; border: 1px solid #3a3e48; border-radius: 9px; }}
        QFrame#rule {{ background: {LINE}; }}
        QLabel[role="title"] {{ font-size: 32px; font-weight: 700; }}
        QLabel[role="brand"] {{ font-size: 15px; font-weight: 700; }}
        QLabel[role="heading"] {{ font-size: 17px; font-weight: 650; }}
        QLabel[role="metric"] {{ font-size: 27px; font-weight: 650; }}
        QLabel[role="caption"], QLabel[role="muted"] {{ color: {MUTED}; }}
        QLabel[role="caption"] {{ font-size: 12px; }}
        QLabel[role="field"], QLabel[role="strong"] {{ font-weight: 600; }}
        QLabel[role="error"], QLabel[role="warning"], QLabel[role="info"] {{
            border: 1px solid {LINE}; border-radius: 7px;
        }}
        QLabel[role="field-error"] {{ color: {ERROR}; }}
        QLabel[role="error"] {{ color: {ERROR}; background: #2a2022; border-color: #543c40; }}
        QLabel[role="warning"] {{ color: {WARN}; background: #28241e; border-color: #4a4034; }}
        QLabel[role="info"] {{ color: {ACCENT}; background: #21262d; border-color: #38424f; }}
        QLabel[role="badge"] {{
            color: {ACCENT}; background: #20242a; border: 1px solid #343943;
            border-radius: 10px; padding: 4px 10px; font-size: 12px;
        }}
        QPushButton {{
            background: #25272c; border: 1px solid #3a3c44; border-radius: 7px;
            padding: 7px 13px; min-height: 22px; font-weight: 600;
        }}
        QPushButton:hover {{ background: #30323a; border-color: #515560; }}
        QPushButton:pressed {{ background: #22242a; }}
        QPushButton:focus {{ border-color: #8593a6; }}
        QPushButton:disabled {{ color: #777a84; background: #202126; border-color: #303139; }}
        QPushButton[role="primary"] {{
            color: #15191e; background: #a7b3c1; border-color: #b6c0cc;
        }}
        QPushButton[role="primary"]:hover {{ background: #bac4d0; }}
        QPushButton[role="primary"]:pressed {{ background: #99a7b7; }}
        QPushButton[role="primary"]:focus {{ border-color: #f0f3f6; }}
        QPushButton[role="primary"]:disabled {{ color: #8e929b; background: #33363d;
            border-color: #40434c; }}
        QPushButton[role="nav"] {{
            background: transparent; border: 1px solid transparent;
            color: {MUTED}; text-align: left; padding: 9px 12px;
        }}
        QPushButton[role="nav"]:hover {{ background: #202126; color: {TEXT}; }}
        QPushButton[role="nav"]:checked {{ background: #25282e; border-color: #373c45;
            color: {TEXT}; }}
        QPushButton[role="nav"]:focus {{ border-color: #8593a6; }}
        QLineEdit, QComboBox, QSpinBox {{
            background: {FIELD}; border: 1px solid {LINE}; border-radius: 7px;
            padding: 7px 10px; min-height: 22px;
        }}
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: #8593a6; }}
        QLineEdit[invalid="true"], QPlainTextEdit[invalid="true"] {{
            border-color: #a26d70; background: #241d20;
        }}
        QComboBox::drop-down {{ background: transparent; border: 0; width: 24px; }}
        QComboBox QAbstractItemView {{ background: #22242a; border: 1px solid #424550;
            selection-background-color: #3a4656; padding: 3px; }}
        QListWidget {{ background: {FIELD}; border: 1px solid {LINE}; border-radius: 7px;
            outline: 0; }}
        QListWidget::item {{ min-height: 23px; padding: 5px 8px; }}
        QListWidget::item:selected {{ background: #384454; color: {TEXT}; }}
        QTableWidget {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 7px;
            alternate-background-color: #202126; gridline-color: {LINE}; }}
        QTableWidget::item {{ padding: 5px 8px; }}
        QTableWidget::item:selected {{ background: #384454; color: {TEXT}; }}
        QHeaderView {{ background: #23252b; }}
        QHeaderView::section {{ background: #23252b; color: {MUTED}; font-weight: 600;
            padding: 9px 8px; border: 0; border-bottom: 1px solid {LINE}; }}
        QPlainTextEdit {{ background: {FIELD}; border: 1px solid {LINE}; border-radius: 7px;
            padding: 8px; }}
        QScrollArea {{ border: 0; }}
        QScrollBar:vertical {{ border: 0; background: #18191c; width: 10px; }}
        QScrollBar:horizontal {{ border: 0; background: #18191c; height: 10px; }}
        QScrollBar::handle {{ background: #44474f; border-radius: 4px; min-width: 24px;
            min-height: 24px; }}
        QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
        QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
        QProgressBar {{ border: 0; background: #2c2e34; border-radius: 3px; }}
        QProgressBar::chunk {{ background: #8798ad; border-radius: 3px; }}
        QToolTip {{ background: {PANEL}; color: {TEXT}; border: 1px solid {LINE}; }}
    """)
    if sys.platform == "win32" and app.platformName() == "windows":
        from .windows_theme import WindowsTitleBars

        if app.findChild(WindowsTitleBars) is None:
            WindowsTitleBars(app, BG, TEXT)


ICONS = {
    "shield": (
        ((10, 2), (17, 5), (17, 10), (15, 14), (10, 18), (5, 14), (3, 10), (3, 5), (10, 2)),
        ((7, 10), (9, 12), (13, 8)),
    ),
    "plus": (((10, 4), (10, 16)), ((4, 10), (16, 10))),
    "report": (
        ((5, 2), (12, 2), (16, 6), (16, 18), (5, 18), (5, 2)),
        ((12, 2), (12, 6), (16, 6)), ((8, 10), (13, 10)), ((8, 14), (13, 14)),
    ),
    "history": (
        ((3, 8), (5, 4), (10, 2), (15, 4), (18, 8), (18, 12),
         (15, 16), (10, 18), (5, 16), (3, 13)),
        ((2, 4), (2, 9), (7, 9)), ((10, 6), (10, 10), (13, 12)),
    ),
    "folder": (((2, 5), (8, 5), (10, 7), (18, 7), (18, 16), (2, 16), (2, 5)),),
    "play": (((7, 4), (16, 10), (7, 16), (7, 4)),),
    "chevron": (((5, 8), (10, 13), (15, 8)),),
    "download": (
        ((10, 2), (10, 13)), ((6, 9), (10, 13), (14, 9)),
        ((3, 13), (3, 17), (17, 17), (17, 13)),
    ),
    "scan": (
        ((7, 3), (3, 3), (3, 7)), ((13, 3), (17, 3), (17, 7)),
        ((17, 13), (17, 17), (13, 17)), ((7, 17), (3, 17), (3, 13)),
        ((6, 10), (14, 10)),
    ),
}


def icon(name: str, color: str = ACCENT) -> QIcon:
    pixmap = QPixmap(40, 40)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color))
    pen.setWidthF(1.4)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    for line in ICONS[name]:
        painter.drawPolyline(QPolygonF([QPointF(x, y) for x, y in line]))
    painter.end()
    return QIcon(pixmap)


class ComboBox(QComboBox):
    """Keep the arrow visible on the flat, styled drop-down."""

    def __init__(self) -> None:
        super().__init__()
        self.arrow = icon("chevron", MUTED)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        option = QStyleOptionComboBox()
        self.initStyleOption(option)
        rect = self.style().subControlRect(
            QStyle.ComplexControl.CC_ComboBox, option, QStyle.SubControl.SC_ComboBoxArrow, self,
        )
        with QPainter(self) as painter:
            mode = QIcon.Mode.Normal if self.isEnabled() else QIcon.Mode.Disabled
            self.arrow.paint(painter, rect, mode=mode)


def label(text: str = "", role: str = "", *, wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setProperty("role", role)
    widget.setWordWrap(wrap)
    return widget


def button(text: str, role: str = "", glyph: str | None = None) -> QPushButton:
    widget = QPushButton(text)
    widget.setProperty("role", role)
    if glyph:
        widget.setIcon(icon(glyph, "#252932" if role == "primary" else ACCENT))
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    return widget


def panel(padding: int = 20) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("panel")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(padding, padding, padding, padding)
    layout.setSpacing(12)
    return frame, layout


def rule() -> QFrame:
    line = QFrame()
    line.setObjectName("rule")
    line.setFixedHeight(1)
    return line


def notice(widget: QLabel, text: str, role: str = "info") -> None:
    widget.setProperty("role", role)
    widget.setText(text)
    widget.setMargin(2 if role == "field-error" else 8)
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.updateGeometry()
    widget.setVisible(bool(text))
