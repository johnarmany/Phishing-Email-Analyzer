# language: Python 3.10+, file: gui/theme.py
# *all colors and the stylesheet live here — change the look in one place*

from __future__ import annotations

DARK = {
    "bg": "#14181d", "surface": "#1c2229", "raised": "#262e37", "border": "#35404b",
    "text": "#e6eaee", "muted": "#9ba7b3", "accent": "#43b8aa", "on_accent": "#08201d",
    "LOW": "#5cc489", "MEDIUM": "#e5bf4a", "HIGH": "#f0914a", "CRITICAL": "#f26b6b",
}
LIGHT = {
    "bg": "#eff2f4", "surface": "#ffffff", "raised": "#e8edf0", "border": "#cfd7dc",
    "text": "#1b2329", "muted": "#56636d", "accent": "#0d7a6f", "on_accent": "#ffffff",
    "LOW": "#1d8348", "MEDIUM": "#8a6500", "HIGH": "#b5500c", "CRITICAL": "#bf272c",
}

MONO = "'Cascadia Mono', Consolas, Menlo, 'DejaVu Sans Mono', monospace"


def stylesheet(c: dict[str, str]) -> str:
    chips = "".join(
        f'QLabel[level="{lv}"] {{ color: {c[lv]}; }}'
        f'QLabel#chip[level="{lv}"] {{ border: 1px solid {c[lv]}; }}'
        for lv in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    )
    return f"""
* {{ font-family: 'Segoe UI', 'Noto Sans', 'Helvetica Neue', Arial, sans-serif; font-size: 13px; }}
QMainWindow, QDialog, QMessageBox {{ background: {c['bg']}; }}
QWidget {{ color: {c['text']}; }}
QLabel {{ background: transparent; }}
QToolTip {{ background: {c['raised']}; color: {c['text']}; border: 1px solid {c['border']}; padding: 4px; }}

QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 8px; }}
QFrame#finding {{ background: {c['raised']}; border-radius: 6px; }}
QLabel#appTitle {{ font-size: 18px; font-weight: 600; }}
QLabel#cardTitle {{ font-size: 14px; font-weight: 600; }}
QLabel#strong {{ font-weight: 600; }}
QLabel#muted {{ color: {c['muted']}; }}
QLabel#verdict {{ font-size: 26px; font-weight: 700; }}
QLabel#score {{ font-size: 26px; font-weight: 700; }}
QLabel#mono {{ font-family: {MONO}; font-size: 12px; color: {c['muted']}; }}
QLabel#chip {{ border: 1px solid {c['border']}; border-radius: 4px; padding: 2px 8px; font-weight: 600; }}
{chips}

QPushButton {{ background: {c['raised']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 7px 14px; }}
QPushButton:hover {{ border-color: {c['accent']}; }}
QPushButton:focus {{ border-color: {c['accent']}; }}
QPushButton:pressed {{ background: {c['border']}; }}
QPushButton:disabled {{ color: {c['muted']}; background: transparent; border-color: {c['border']}; }}
QPushButton#primary {{ background: {c['accent']}; color: {c['on_accent']}; border-color: {c['accent']};
    font-weight: 600; font-size: 14px; padding: 10px 18px; }}
QPushButton#primary:hover, QPushButton#primary:focus {{ border-color: {c['text']}; }}
QPushButton#primary:disabled {{ background: {c['raised']}; color: {c['muted']}; border-color: {c['border']}; }}
QPushButton::menu-indicator {{ width: 0; }}
QMenu {{ background: {c['surface']}; border: 1px solid {c['border']}; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 4px; }}
QMenu::item:selected {{ background: {c['accent']}; color: {c['on_accent']}; }}

QPlainTextEdit {{ background: {c['bg']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 6px;
    font-family: {MONO}; font-size: 12px;
    selection-background-color: {c['accent']}; selection-color: {c['on_accent']}; }}
QPlainTextEdit:focus {{ border-color: {c['accent']}; }}
QPlainTextEdit[dragging="true"] {{ border: 2px dashed {c['accent']}; }}

QComboBox {{ background: {c['bg']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 7px 10px; }}
QComboBox:focus, QComboBox:on {{ border-color: {c['accent']}; }}
QComboBox QLineEdit {{ background: transparent; border: none; padding: 0;
    selection-background-color: {c['accent']}; selection-color: {c['on_accent']}; }}
QComboBox QAbstractItemView {{ background: {c['surface']}; border: 1px solid {c['border']}; outline: none;
    selection-background-color: {c['accent']}; selection-color: {c['on_accent']}; }}

QTabWidget::pane {{ border: none; border-top: 1px solid {c['border']}; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {c['muted']}; padding: 9px 14px; border-bottom: 2px solid transparent; }}
QTabBar::tab:hover {{ color: {c['text']}; }}
QTabBar::tab:selected {{ color: {c['text']}; border-bottom-color: {c['accent']}; }}

QScrollArea, QScrollArea > QWidget > QWidget#scrollBody {{ background: transparent; border: none; }}
QTableWidget {{ background: transparent; border: none; gridline-color: {c['border']};
    selection-background-color: {c['raised']}; selection-color: {c['text']}; outline: none; }}
QTableWidget::item {{ padding: 6px 8px; border-bottom: 1px solid {c['border']}; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{ background: {c['surface']}; color: {c['muted']}; border: none;
    border-bottom: 1px solid {c['border']}; padding: 7px 8px; font-weight: 600; }}
QSplitter::handle {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle {{ background: {c['border']}; border-radius: 5px; min-height: 28px; min-width: 28px; }}
QScrollBar::handle:hover {{ background: {c['muted']}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
"""
