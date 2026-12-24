# language: Python 3.10+, file: gui/widgets.py
# *small reusable widgets*

from __future__ import annotations
from PySide6.QtCore import QRect, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QScrollArea, QSizePolicy,
    QStyledItemDelegate, QVBoxLayout, QWidget,
)
from analyzer.scoring import THRESHOLDS


def label(text: str = "", name: str = "", wrap: bool = False, selectable: bool = False) -> QLabel:
    """Plain-text label. Email content is attacker-controlled, so it must
    never be interpreted as rich text (Qt's default is to guess)."""
    w = QLabel()
    w.setTextFormat(Qt.TextFormat.PlainText)
    w.setText(text)
    if name:
        w.setObjectName(name)
    w.setWordWrap(wrap)
    if selectable:
        w.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return w


def breakable(text: str) -> str:
    """Let long URLs wrap: zero-width spaces after separators."""
    for ch in "/.?&=-_@":
        text = text.replace(ch, ch + "\u200b")
    return text


def set_level(w: QWidget, level: str) -> None:
    w.setProperty("level", level)
    w.style().unpolish(w)
    w.style().polish(w)


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())


def scroll_column() -> tuple[QScrollArea, QVBoxLayout]:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    body = QWidget()
    body.setObjectName("scrollBody")
    col = QVBoxLayout(body)
    col.setContentsMargins(0, 12, 6, 4)
    col.setSpacing(8)
    area.setWidget(body)
    return area, col


class WrapDelegate(QStyledItemDelegate):
    """Row height that counts the stylesheet padding, so wrapped text isn't cut off."""

    def sizeHint(self, option, index):
        hint = super().sizeHint(option, index)
        width = self.parent().columnWidth(index.column()) - 28
        text = str(index.data() or "")
        flags = Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignLeft
        rect = self.parent().fontMetrics().boundingRect(QRect(0, 0, max(width, 40), 10000), flags, text)
        return QSize(hint.width(), rect.height() + 18)


class EmailEditor(QPlainTextEdit):
    """Text box that opens a dropped file instead of pasting its path."""

    file_dropped = Signal(str)

    def _set_dragging(self, on: bool) -> None:
        self.setProperty("dragging", on)
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            self._set_dragging(True)
            e.acceptProposedAction()
        else:
            super().dragEnterEvent(e)

    def dragMoveEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
        else:
            super().dragMoveEvent(e)

    def dragLeaveEvent(self, e):
        self._set_dragging(False)
        super().dragLeaveEvent(e)

    def dropEvent(self, e):
        self._set_dragging(False)
        if e.mimeData().hasUrls():
            path = e.mimeData().urls()[0].toLocalFile()
            e.acceptProposedAction()
            if path:
                self.file_dropped.emit(path)
        else:
            super().dropEvent(e)


class RiskMeter(QWidget):
    """Score on a segmented scale, so the distance to the next level is visible."""

    MAX = 120

    def __init__(self):
        super().__init__()
        self._colors: dict[str, str] = {}
        self._score: int | None = None
        self.setMinimumHeight(44)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_colors(self, colors: dict[str, str]) -> None:
        self._colors = colors
        self.update()

    def set_score(self, score: int | None) -> None:
        self._score = score
        self.setAccessibleName("No score" if score is None else f"Risk score {score}")
        self.update()

    def paintEvent(self, _):
        if not self._colors:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, top, h = self.width(), 10, 10
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(0, top, w, h), 5, 5)
        fill = None if self._score is None else min(self._score, self.MAX) / self.MAX * w
        current = None
        if self._score is not None:
            current = [n for n, t in THRESHOLDS if self._score >= t][-1]
        starts = [t for _, t in THRESHOLDS] + [self.MAX]
        font = p.font()
        font.setPixelSize(11)
        p.setFont(font)
        for i, (name, start) in enumerate(THRESHOLDS):
            x0, x1 = start / self.MAX * w, starts[i + 1] / self.MAX * w
            seg = QRectF(x0, top, x1 - x0 - (2 if i < len(THRESHOLDS) - 1 else 0), h)
            p.save()
            p.setClipPath(clip)
            p.fillRect(seg, QColor(self._colors["raised"]))
            if fill is not None and fill > x0:
                p.fillRect(QRectF(x0, top, min(seg.width(), fill - x0), h),
                           QColor(self._colors[current]))
            p.restore()
            p.setPen(QColor(self._colors[current] if name == current else self._colors["muted"]))
            p.drawText(QRectF(x0, top + h + 4, x1 - x0, 16),
                       Qt.AlignmentFlag.AlignLeft, f"{name.capitalize()} {start}+")
        if fill is not None:
            x = max(2.0, min(fill, w - 2.0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(self._colors["text"]))
            p.drawRoundedRect(QRectF(x - 2, top - 5, 4, h + 10), 2, 2)


class FindingCard(QFrame):
    def __init__(self, rule_id: str, points: int, description: str, evidence: str):
        super().__init__()
        self.setObjectName("finding")
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 10, 12, 10)
        row.setSpacing(12)
        chip = label(f"+{points}", "chip")
        chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
        chip.setFixedWidth(48)
        chip.setToolTip("Points this rule adds to the score")
        set_level(chip, "CRITICAL" if points >= 25 else "HIGH" if points >= 15 else "MEDIUM")
        row.addWidget(chip, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(3)
        col.addWidget(label(description, "strong", wrap=True))
        ev = label(breakable(evidence), "mono", wrap=True)
        col.addWidget(ev)
        row.addLayout(col, 1)
        row.addWidget(label(rule_id, "muted"), 0, Qt.AlignmentFlag.AlignTop)
