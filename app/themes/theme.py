"""Design system: palettes and the Qt style sheet."""
from __future__ import annotations

PALETTES = {
    "dark": {"bg": "#0b1020", "surface": "#101a30", "card": "#15213c", "border": "#25345a", "text": "#e6ebf5", "muted": "#8d99b8",
             "accent": "#3b82f6", "cyan": "#22d3ee", "violet": "#8b5cf6", "hover": "#1b2a4d", "input": "#0e172b", "plot": "#0e172b"},
    "light": {"bg": "#f1f5fc", "surface": "#ffffff", "card": "#ffffff", "border": "#d3dcf0", "text": "#0f172a", "muted": "#586583",
              "accent": "#2563eb", "cyan": "#0891b2", "violet": "#7c3aed", "hover": "#e4ecfb", "input": "#f7f9fe", "plot": "#ffffff"},
}
LEVEL_COLORS = {"ok": "#22c55e", "warn": "#f59e0b", "bad": "#ef4444", "unknown": "#6b7280"}

_QSS = """
* { font-family: 'Segoe UI', 'Inter', 'Helvetica Neue', Arial, sans-serif; font-size: 13px; color: @text; }
QMainWindow, QWidget#Root, QStackedWidget, QScrollArea, QScrollArea > QWidget > QWidget { background: @bg; }
QWidget#Page { background: @bg; }
QFrame#TopBar { background: @surface; border-bottom: 1px solid @border; }
QFrame#Sidebar { background: @surface; border-right: 1px solid @border; }
QLabel#AppName { font-size: 17px; font-weight: 700; }
QLabel#Tagline { color: @muted; font-size: 11px; }
QLabel#Logo { color: white; font-weight: 800; font-size: 16px; border-radius: 10px;
  background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 @accent, stop:1 @violet); }
QLabel#PageTitle { font-size: 22px; font-weight: 700; }
QLabel#PageSub, QLabel#Muted, QLabel#CardSub { color: @muted; }
QLabel#CardTitle { color: @muted; font-size: 11px; font-weight: 600; }
QLabel#CardValue { font-size: 16px; font-weight: 700; }
QLabel#Note { color: @muted; background: @card; border: 1px solid @border; border-radius: 8px; padding: 8px 10px; }
QLabel#SectionTitle { font-size: 14px; font-weight: 700; color: @cyan; }
QFrame#Card { background: @card; border: 1px solid @border; border-radius: 14px; }
QFrame#Card:hover { border: 1px solid @accent; }
QFrame#Hero { border-radius: 18px; border: 1px solid @border;
  background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 @card, stop:1 @hover); }
QPushButton { background: @card; border: 1px solid @border; border-radius: 9px; padding: 7px 14px; }
QPushButton:hover { background: @hover; border: 1px solid @accent; }
QPushButton:pressed { background: @accent; }
QPushButton:disabled { color: @muted; }
QPushButton#Primary { color: white; font-weight: 700; border: none; padding: 9px 20px;
  background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 @accent, stop:1 @violet); }
QPushButton#Primary:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 @cyan, stop:1 @accent); }
QPushButton#Primary:disabled { background: @border; color: @muted; }
QPushButton#NavButton { text-align: left; border: none; border-radius: 10px; padding: 11px 14px; background: transparent; font-size: 13px; }
QPushButton#NavButton:hover { background: @hover; }
QPushButton#NavButton:checked { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 @accent, stop:1 @violet); color: white; font-weight: 700; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit { background: @input; border: 1px solid @border; border-radius: 9px; padding: 7px 10px; selection-background-color: @accent; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus { border: 1px solid @cyan; }
QComboBox QAbstractItemView { background: @card; border: 1px solid @border; selection-background-color: @accent; }
QTableWidget { background: @card; alternate-background-color: @input; border: 1px solid @border; border-radius: 10px; gridline-color: @border; }
QTableWidget::item:selected { background: @accent; color: white; }
QHeaderView::section { background: @surface; color: @muted; border: none; border-bottom: 1px solid @border; padding: 7px; font-weight: 600; }
QTabWidget::pane { border: 1px solid @border; border-radius: 10px; top: -1px; background: @bg; }
QTabBar::tab { background: transparent; padding: 8px 14px; margin-right: 3px; border-radius: 8px; color: @muted; }
QTabBar::tab:selected { background: @card; color: @text; border: 1px solid @border; }
QTabBar::tab:hover { color: @text; }
QProgressBar { background: @border; border: none; height: 3px; }
QProgressBar::chunk { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 @cyan, stop:1 @violet); }
QScrollBar:vertical { background: transparent; width: 10px; } QScrollBar::handle:vertical { background: @border; border-radius: 5px; min-height: 30px; }
QScrollBar:horizontal { background: transparent; height: 10px; } QScrollBar::handle:horizontal { background: @border; border-radius: 5px; min-width: 30px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QToolTip { background: @card; color: @text; border: 1px solid @border; }
"""


def build_stylesheet(theme: str) -> str:
    palette = PALETTES.get(theme, PALETTES["dark"])
    qss = _QSS
    for key in sorted(palette, key=len, reverse=True):
        qss = qss.replace("@" + key, palette[key])
    return qss


def palette(theme: str) -> dict:
    return PALETTES.get(theme, PALETTES["dark"])
