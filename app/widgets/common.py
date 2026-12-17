"""Reusable widgets: stat cards, data tables, pulse indicator, helpers."""
from __future__ import annotations

import csv
import json

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QGuiApplication, QKeySequence, QPainter
from PySide6.QtWidgets import (QAbstractItemView, QFileDialog, QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QLabel,
                               QMessageBox, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from app.reports.exporter import rows_to_csv
from app.themes.theme import LEVEL_COLORS


def copy_text(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def make_button(text: str, primary: bool = False, tip: str = "") -> QPushButton:
    btn = QPushButton(text)
    if primary:
        btn.setObjectName("Primary")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if tip:
        btn.setToolTip(tip)
    return btn


def label(text: str = "", name: str = "", wrap: bool = True) -> QLabel:
    lab = QLabel(text)
    if name:
        lab.setObjectName(name)
    lab.setWordWrap(wrap)
    lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


def info(parent, title: str, text: str) -> None:
    QMessageBox.information(parent, title, text)


def warn(parent, title: str, text: str) -> None:
    QMessageBox.warning(parent, title, text)


class PulseDot(QWidget):
    """Status light that pulses while work is in progress."""

    def __init__(self) -> None:
        super().__init__()
        self.setFixedSize(14, 14)
        self._color, self._phase, self._busy = QColor(LEVEL_COLORS["unknown"]), 0, False
        self._timer = QTimer(self)
        self._timer.setInterval(60)
        self._timer.timeout.connect(self._tick)

    def set_state(self, level: str, busy: bool = False) -> None:
        self._color, self._busy = QColor(LEVEL_COLORS.get(level, LEVEL_COLORS["unknown"])), busy
        self._timer.start() if busy else self._timer.stop()
        self.update()

    def _tick(self) -> None:
        self._phase = (self._phase + 1) % 20
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QColor(self._color)
        c.setAlpha(int(110 + 145 * abs(10 - self._phase) / 10) if self._busy else 255)
        p.setBrush(c)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(2, 2, 10, 10)


class StatCard(QFrame):
    def __init__(self, title: str, copyable: bool = True) -> None:
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(92)
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(22)
        shadow.setOffset(0, 5)
        shadow.setColor(QColor(0, 0, 0, 70))
        self.setGraphicsEffect(shadow)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(3)
        top = QHBoxLayout()
        self.title = label(title.upper(), "CardTitle", wrap=False)
        self.dot = PulseDot()
        top.addWidget(self.title)
        top.addStretch()
        top.addWidget(self.dot)
        self.value = label("-", "CardValue")
        self.sub = label("", "CardSub")
        self.sub.setStyleSheet("font-size:10px;")
        lay.addLayout(top)
        lay.addWidget(self.value)
        lay.addWidget(self.sub)
        self._copyable = copyable
        if copyable:
            self.setToolTip("Double-click to copy the value")
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_value(self, value, level: str = "unknown", sub: str | None = None) -> None:
        self.value.setText(str(value))
        self.value.setStyleSheet(f"color:{LEVEL_COLORS.get(level, LEVEL_COLORS['unknown'])}; font-size:15px; font-weight:700;" if level != "unknown" else "")
        self.dot.set_state(level)
        self.sub.setText(f"Measured: {sub}" if sub else "")

    def mouseDoubleClickEvent(self, _event) -> None:
        if self._copyable:
            copy_text(self.value.text())


class DataTable(QTableWidget):
    def __init__(self, headers: list[str]) -> None:
        super().__init__(0, len(headers))
        self.headers = headers
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().setVisible(False)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(True)
        self.horizontalHeader().setStretchLastSection(True)

    def set_rows(self, rows: list[list]) -> None:
        self.setRowCount(0)
        self.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                self.setItem(r, c, QTableWidgetItem("" if value is None else str(value)))
        self.resizeColumnsToContents()
        for c in range(self.columnCount()):
            if self.columnWidth(c) > 460:
                self.setColumnWidth(c, 460)
        self.resizeRowsToContents()

    def rows(self) -> list[list[str]]:
        return [[(self.item(r, c).text() if self.item(r, c) else "") for c in range(self.columnCount())] for r in range(self.rowCount())]

    def selected_text(self) -> str:
        idx = sorted({i.row() for i in self.selectedIndexes()})
        return "\n".join("\t".join(self.item(r, c).text() if self.item(r, c) else "" for c in range(self.columnCount())) for r in idx)

    def all_text(self) -> str:
        return "\n".join("\t".join(r) for r in self.rows())

    def keyPressEvent(self, event) -> None:
        if event.matches(QKeySequence.StandardKey.Copy):
            copy_text(self.selected_text() or self.all_text())
        else:
            super().keyPressEvent(event)


def header(title: str, subtitle: str = "") -> QWidget:
    box = QWidget()
    lay = QVBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 4)
    lay.setSpacing(2)
    lay.addWidget(label(title, "PageTitle", wrap=False))
    if subtitle:
        lay.addWidget(label(subtitle, "PageSub"))
    return box


def save_rows(parent, headers: list[str], rows: list[list], default_name: str, export_dir: str) -> str | None:
    path, selected = QFileDialog.getSaveFileName(parent, "Export", f"{export_dir}/{default_name}", "CSV (*.csv);;JSON (*.json);;Text (*.txt)")
    if not path:
        return None
    try:
        if path.lower().endswith(".json"):
            content = json.dumps([dict(zip(headers, r)) for r in rows], indent=2, ensure_ascii=False)
        elif path.lower().endswith(".txt"):
            content = "\n".join("\t".join(map(str, r)) for r in [headers] + rows)
        else:
            content = rows_to_csv(headers, rows)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
    except OSError as exc:
        warn(parent, "Export failed", f"The file could not be written: {exc}")
        return None
    return path
