# language: Python 3.10+, file: gui/main_window.py
# *PySide6 desktop window — email source on the left, verdict and details on the right*

from __future__ import annotations
from datetime import datetime
from pathlib import Path
from PySide6.QtCore import QSettings, Qt, QThread, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QMainWindow, QMenu, QMessageBox, QPushButton, QSplitter,
    QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)
from analyzer.parser import parse_email
from analyzer.rules import evaluate, url_flags
from analyzer.scoring import score
from analyzer import domain_check, history, export
from gui.theme import DARK, LIGHT, stylesheet
from gui.widgets import (
    EmailEditor, FindingCard, RiskMeter, WrapDelegate, breakable, clear_layout, label,
    scroll_column, set_level,
)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
MAX_FILE_BYTES = 25 * 1024 * 1024
VERDICTS = {
    "LOW": "Few or no phishing signs were found.",
    "MEDIUM": "Some warning signs. Check the evidence before you act.",
    "HIGH": "Strong phishing signs. Do not click or reply.",
    "CRITICAL": "Many strong phishing signs. Treat this as phishing and report it.",
}


def _card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("card")
    col = QVBoxLayout(frame)
    col.setContentsMargins(16, 14, 16, 14)
    col.setSpacing(10)
    return frame, col


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    t.horizontalHeader().setHighlightSections(False)
    t.verticalHeader().hide()
    t.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    t.setShowGrid(False)
    t.setWordWrap(True)
    t.setItemDelegate(WrapDelegate(t))
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    return t


class DomainWorker(QThread):
    """Runs the lookup off the UI thread, so a slow network never freezes the window."""

    done = Signal(object, str)  # DomainInfo or None, error text

    def __init__(self, domain: str, parent=None):
        super().__init__(parent)
        self._domain = domain

    def run(self):
        try:
            self.done.emit(domain_check.check_domain(self._domain), "")
        except ValueError as e:
            self.done.emit(None, str(e))
        except Exception as e:  # never leave the button stuck on "Checking"
            self.done.emit(None, f"The check failed: {e}")


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Phishing Email Detection & Analyzer")
        self.resize(1240, 800)
        self.setMinimumSize(1040, 640)
        self._current = None
        self._file_bytes: bytes | None = None  # exact file content until the text is edited
        self._history: list[dict] = []
        self._base_hits = []              # findings from the email itself
        self._domain_hits: dict = {}      # domain -> findings from Check domain
        self._worker: DomainWorker | None = None
        self._settings = QSettings("PhishingAnalyzer", "PhishingAnalyzer")

        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(18, 14, 18, 12)
        root.setSpacing(12)
        root.addLayout(self._build_header())
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(12)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_source())
        splitter.addWidget(self._build_results())
        splitter.setSizes([460, 740])
        root.addWidget(splitter, 1)
        root.addWidget(label("Links are never opened and attachments are never run. Only Check domain uses the "
                             "internet. The score is an indicator, not proof.", "muted"))
        self.setCentralWidget(central)

        QShortcut(QKeySequence.StandardKey.Open, self, self._load_eml)
        for key in ("Ctrl+Return", "Ctrl+Enter"):
            QShortcut(QKeySequence(key), self, self._analyze)

        self._apply_theme(self._settings.value("theme", "dark") == "dark")
        self._show_result()
        self._refresh_history()
        self.input_edit.setFocus()

    # --- layout ---
    def _build_header(self):
        row = QHBoxLayout()
        row.addWidget(label("Phishing Email Analyzer", "appTitle"))
        row.addStretch(1)
        self.theme_btn = QPushButton()
        self.theme_btn.clicked.connect(lambda: self._apply_theme(not self._dark))
        row.addWidget(self.theme_btn)
        return row

    def _build_source(self):
        frame, col = _card()
        frame.setMinimumWidth(410)
        row = QHBoxLayout()
        row.addWidget(label("Email source", "cardTitle"))
        row.addStretch(1)
        self.load_btn = QPushButton("Open .eml")
        self.load_btn.setToolTip("Open an email file (Ctrl+O)")
        self.load_btn.clicked.connect(self._load_eml)
        row.addWidget(self.load_btn)
        self.sample_btn = QPushButton("Samples")
        menu = QMenu(self.sample_btn)
        menu.addAction("Phishing example", lambda: self._open_path(SAMPLES / "phishing_sample.eml"))
        menu.addAction("Safe newsletter", lambda: self._open_path(SAMPLES / "benign_newsletter.eml"))
        self.sample_btn.setMenu(menu)
        row.addWidget(self.sample_btn)
        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self._clear)
        row.addWidget(self.clear_btn)
        col.addLayout(row)

        self.input_edit = EmailEditor()
        self.input_edit.setPlaceholderText(
            "Drop an .eml file here, or paste the raw email.\n\n"
            "Include the full headers (From, Reply-To, Authentication-Results). "
            "Without them only the body can be checked.\n\n"
            "Gmail: open the message, then More > Show original.")
        self.input_edit.file_dropped.connect(self._open_path)
        self.input_edit.textChanged.connect(self._on_text_changed)
        col.addWidget(self.input_edit, 1)

        self.source_status = label("", "muted", wrap=True)
        col.addWidget(self.source_status)
        self.analyze_btn = QPushButton("Analyze email")
        self.analyze_btn.setObjectName("primary")
        self.analyze_btn.setToolTip("Ctrl+Enter")
        self.analyze_btn.setEnabled(False)
        self.analyze_btn.clicked.connect(self._analyze)
        col.addWidget(self.analyze_btn)
        return frame

    def _build_results(self):
        box = QWidget()
        outer = QVBoxLayout(box)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(12)

        verdict, col = _card()
        row = QHBoxLayout()
        self.risk_label = label("", "verdict")
        row.addWidget(self.risk_label)
        row.addStretch(1)
        self.score_label = label("", "score")
        row.addWidget(self.score_label)
        self.score_unit = label("points", "muted")
        row.addWidget(self.score_unit, 0, Qt.AlignmentFlag.AlignBottom)
        col.addLayout(row)
        self.verdict_text = label("", wrap=True)
        col.addWidget(self.verdict_text)
        self.meter = RiskMeter()
        col.addWidget(self.meter)
        outer.addWidget(verdict)

        details, col = _card()
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)
        self.tabs.tabBar().setExpanding(False)
        area, self.overview_col = scroll_column()
        self.tabs.addTab(area, "Overview")
        area, self.findings_col = scroll_column()
        self.tabs.addTab(area, "Findings")
        self.url_table = _table(["Link goes to", "Shown as", "Warnings"])
        self.url_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tabs.addTab(self.url_table, "Links")
        self.tabs.addTab(self._build_domain(), "Domain")
        area, self.actions_col = scroll_column()
        self.tabs.addTab(area, "What to do")
        self.tabs.addTab(self._build_history(), "History")
        col.addWidget(self.tabs, 1)

        row = QHBoxLayout()
        row.addStretch(1)
        self.save_btn = QPushButton("Save to history")
        self.save_btn.clicked.connect(self._save_history)
        row.addWidget(self.save_btn)
        self.export_btn = QPushButton("Export report")
        menu = QMenu(self.export_btn)
        menu.addAction("HTML", self._export_html)
        menu.addAction("Text", self._export_txt)
        menu.addAction("JSON", self._export_json)
        self.export_btn.setMenu(menu)
        row.addWidget(self.export_btn)
        col.addLayout(row)
        outer.addWidget(details, 1)
        return box

    def _build_domain(self):
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 12, 0, 0)
        row = QHBoxLayout()
        self.domain_box = QComboBox()
        self.domain_box.setEditable(True)
        self.domain_box.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.domain_box.lineEdit().setPlaceholderText("Domain, for example facebook.com")
        self.domain_box.lineEdit().returnPressed.connect(self._check_domain)
        row.addWidget(self.domain_box, 1)
        self.domain_btn = QPushButton("Check domain")
        self.domain_btn.setToolTip("Looks up WHOIS and DNS records. Needs internet.")
        self.domain_btn.clicked.connect(self._check_domain)
        row.addWidget(self.domain_btn)
        col.addLayout(row)
        area, self.domain_col = scroll_column()
        col.addWidget(area, 1)
        self._domain_message("Checks how old the domain is (WHOIS) and its mail records (MX, SPF, DMARC). "
                             "Needs internet, but never visits the site.")
        return page

    def _build_history(self):
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 8, 0, 0)
        self.history_note = label("", "muted", wrap=True)
        col.addWidget(self.history_note)
        self.history_table = _table(["Saved", "Risk", "Points", "From", "Subject"])
        h = self.history_table.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        h.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.history_table.itemSelectionChanged.connect(self._show_history_detail)
        col.addWidget(self.history_table, 2)
        self.history_area, self.history_col = scroll_column()
        self.history_area.hide()
        col.addWidget(self.history_area, 1)
        return page

    # --- theme ---
    def _apply_theme(self, dark: bool):
        self._dark = dark
        self._colors = DARK if dark else LIGHT
        self.setStyleSheet(stylesheet(self._colors))
        self.meter.set_colors(self._colors)
        self.theme_btn.setText("Light theme" if dark else "Dark theme")
        self._settings.setValue("theme", "dark" if dark else "light")

    # --- input ---
    def _load_eml(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open email", "", "Email files (*.eml);;All files (*)")
        if path:
            self._open_path(path)

    def _open_path(self, path):
        path = Path(path)
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise OSError("The file is larger than 25 MB.")
            data = path.read_bytes()
        except OSError as e:
            QMessageBox.warning(self, "Could not open file", f"{path.name}\n\n{e}")
            return
        self.input_edit.setPlainText(data.decode("utf-8", errors="replace"))
        self._file_bytes = data
        self._analyze()
        self.source_status.setText(path.name)

    def _clear(self):
        self.input_edit.clear()
        self._current = None
        self._show_result()
        self.source_status.setText("")
        self._reset_domain()

    def _on_text_changed(self):
        self._file_bytes = None
        self.analyze_btn.setEnabled(bool(self.input_edit.toPlainText().strip()))
        self.source_status.setText(
            "Text changed. Analyze again to update the result." if self._current else "")

    def _analyze(self):
        text = self.input_edit.toPlainText()
        if not text.strip():
            return
        parsed = parse_email(self._file_bytes if self._file_bytes is not None else text)
        self._base_hits = evaluate(parsed)
        self._current = score(self._base_hits, parsed=parsed)
        self._reset_domain(domain_check.email_domains(parsed))
        self.source_status.setText("")
        self._show_result()
        self.tabs.setCurrentIndex(0)

    # --- results ---
    def _show_result(self):
        r = self._current
        for b in (self.save_btn, self.export_btn):
            b.setEnabled(r is not None)
        for col in (self.overview_col, self.findings_col, self.actions_col):
            clear_layout(col)
        self.url_table.setRowCount(0)
        self.meter.set_score(r.total_points if r else None)
        self.score_unit.setVisible(r is not None)
        self.save_btn.setText("Save to history")

        if r is None:
            set_level(self.risk_label, "")
            self.risk_label.setText("No email analyzed yet")
            self.score_label.setText("")
            self.verdict_text.setText("Open or paste an email, or try one from Samples.")
            for col in (self.overview_col, self.findings_col, self.actions_col):
                col.addWidget(label("Analyze an email to see details here.", "muted"))
                col.addStretch(1)
            self.tabs.setTabText(1, "Findings")
            self.tabs.setTabText(2, "Links")
            return

        p = r.parsed
        self.risk_label.setText(f"{r.risk_level.capitalize()} risk")
        self.score_label.setText(str(r.total_points))
        for w in (self.risk_label, self.score_label):
            set_level(w, r.risk_level)
        text = VERDICTS[r.risk_level]
        if not p.from_header:
            text += " No sender header was found, so the sender could not be checked."
        self.verdict_text.setText(text)

        self._fill_overview(p)
        self._fill_findings(self.findings_col, r.hits)
        for i, action in enumerate(export.actions_for(r.risk_level), 1):
            row = QHBoxLayout()
            row.addWidget(label(f"{i}.", "strong"), 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(label(action, wrap=True), 1)
            self.actions_col.addLayout(row)
        self.actions_col.addStretch(1)
        self._fill_urls(p.urls)
        self.tabs.setTabText(1, f"Findings ({len(r.hits)})")
        self.tabs.setTabText(2, f"Links ({len(p.urls)})")

    def _fill_overview(self, p):
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(9)
        grid.setColumnStretch(1, 1)
        rows = [
            ("Subject", p.subject or "(none)"),
            ("Sender name", p.from_display or "(none)"),
            ("Sender address", p.from_addr or "(none)"),
            ("Reply-To", p.reply_to or "(none)"),
            ("Attachments", ", ".join(p.attachments) or "(none)"),
        ]
        for i, (name, value) in enumerate(rows):
            grid.addWidget(label(name, "muted"), i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(value, wrap=True, selectable=True), i, 1)
        chips = QHBoxLayout()
        chips.setSpacing(6)
        for mech in ("spf", "dkim", "dmarc"):
            value = p.auth_results.get(mech, "missing")
            chip = label(f"{mech.upper()} {value}", "chip")
            set_level(chip, "LOW" if value == "pass" else
                      "CRITICAL" if value in ("fail", "softfail") else "MEDIUM")
            chips.addWidget(chip)
        chips.addStretch(1)
        grid.addWidget(label("Authentication", "muted"), len(rows), 0)
        grid.addLayout(chips, len(rows), 1)
        self.overview_col.addLayout(grid)

        top = sorted(self._current.hits, key=lambda h: -h.points)[:3]
        if top:
            self.overview_col.addSpacing(8)
            self.overview_col.addWidget(label("Main reasons", "cardTitle"))
            for h in top:
                self.overview_col.addWidget(FindingCard(h.rule_id, h.points, h.description, h.evidence))
        self.overview_col.addStretch(1)

    @staticmethod
    def _fill_findings(col, hits):
        for h in sorted(hits, key=lambda h: -h.points):
            col.addWidget(FindingCard(h.rule_id, h.points, h.description, h.evidence))
        if not hits:
            col.addWidget(label("No rules were triggered.", "muted"))
        col.addStretch(1)

    def _fill_urls(self, urls):
        self.url_table.setRowCount(len(urls))
        for i, u in enumerate(urls):
            flags = "\n".join(r.description for r in url_flags(u)) or "None"
            for j, text in enumerate((breakable(u.raw), breakable(u.anchor_text) or "(no link text)", flags)):
                self.url_table.setItem(i, j, QTableWidgetItem(text))

    # --- domain check ---
    def _reset_domain(self, domains=()):
        self._domain_hits = {}
        self.domain_box.clear()
        self.domain_box.addItems(domains)
        self._domain_message("Checks how old the domain is (WHOIS) and its mail records (MX, SPF, DMARC). "
                             "Needs internet, but never visits the site.")

    def _domain_message(self, text: str):
        clear_layout(self.domain_col)
        self.domain_col.addWidget(label(text, "muted", wrap=True))
        self.domain_col.addStretch(1)

    def _check_domain(self):
        text = self.domain_box.currentText().strip()
        if not text or self._worker is not None:
            return
        self.domain_btn.setEnabled(False)
        self.domain_btn.setText("Checking...")
        self._domain_message(f"Looking up {text}. This can take a few seconds.")
        self._worker = DomainWorker(text, self)
        email = self._current.parsed if self._current else None
        self._worker.done.connect(lambda info, err: self._domain_done(info, err, email))
        self._worker.start()

    def _domain_done(self, info, error: str, email):
        self._worker.wait()
        self._worker.deleteLater()
        self._worker = None
        self.domain_btn.setEnabled(True)
        self.domain_btn.setText("Check domain")
        current = self._current.parsed if self._current else None
        if current is not email:
            return  # another email was opened meanwhile; this answer is not about it
        if error:
            self._domain_message(error)
            return
        hits = []
        in_email = current is not None and info.domain in domain_check.email_domains(current)
        if in_email:
            hits = domain_check.domain_hits(info, is_sender=info.domain == current.from_domain)
            self._domain_hits[info.domain] = hits
            best = {}
            for h in (h for hs in self._domain_hits.values() for h in hs):
                if h.rule_id not in best or h.points > best[h.rule_id].points:
                    best[h.rule_id] = h  # count each rule once, like the email rules
            self._current = score(self._base_hits + list(best.values()), parsed=current)
            self._show_result()
        self._show_domain(info, hits, in_email)

    def _show_domain(self, info, hits, in_email: bool):
        clear_layout(self.domain_col)
        if info.whois_error and info.dns_error:
            self._domain_message(f"No connection, and {info.domain} has no saved result. "
                                 "The rest of the program works offline.")
            return
        if info.saved_parts:
            when = info.whois_checked if "whois" in info.saved_parts else info.dns_checked
            when = datetime.fromisoformat(when).astimezone().strftime("%Y-%m-%d %H:%M")
            what = {"whois": "WHOIS", "dns": "DNS"}
            parts = " and ".join(what[x] for x in info.saved_parts)
            note = label(f"No answer from {parts}. Showing the result saved on {when}.", "strong", wrap=True)
            set_level(note, "MEDIUM")
            self.domain_col.addWidget(note)

        age = info.age_days()
        if info.registered is False:
            created = "Not registered"
        elif age is None:
            created = info.whois_error or "Not published"
        else:
            span = f"{age} days" if age < 730 else f"{age // 365} years"
            created = f"{info.created} ({span} ago)"
        missing = info.dns_error or "None"
        rows = [("Domain", info.domain), ("Registered on", created), ("Expires on", info.expires or "Unknown"),
                ("Registrar", info.registrar or "Unknown"), ("Mail servers (MX)", ", ".join(info.mx[:3]) or missing),
                ("SPF", info.spf or missing), ("DMARC", info.dmarc or missing)]
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(9)
        grid.setColumnStretch(1, 1)
        for i, (name, value) in enumerate(rows):
            grid.addWidget(label(name, "muted"), i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(breakable(value), wrap=True), i, 1)
        self.domain_col.addLayout(grid)
        self.domain_col.addSpacing(8)
        if hits:
            self.domain_col.addWidget(label("Added to the score", "cardTitle"))
            for h in hits:
                self.domain_col.addWidget(FindingCard(h.rule_id, h.points, h.description, h.evidence))
        else:
            self.domain_col.addWidget(label("Nothing suspicious to add to the score." if in_email else
                                            "This domain is not in the email, so the score did not change.", "muted"))
        self.domain_col.addWidget(label(f"Same as: whois {info.domain}  |  dig {info.domain} MX  |  "
                                        f"dig {info.domain} TXT  |  dig _dmarc.{info.domain} TXT", "mono", wrap=True))
        self.domain_col.addStretch(1)

    def closeEvent(self, e):
        if self._worker is not None:
            self._worker.done.disconnect()
            self._worker.wait()
        super().closeEvent(e)

    # --- export / history ---
    def _export_json(self):
        self._export(export.to_json, "JSON (*.json)", "report.json")

    def _export_txt(self):
        self._export(export.to_text, "Text (*.txt)", "report.txt")

    def _export_html(self):
        self._export(export.to_html, "HTML (*.html)", "report.html")

    def _export(self, fn, filt, default_name):
        if not self._current:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export report", default_name, filt)
        if not path:
            return
        try:
            Path(path).write_text(fn(self._current), encoding="utf-8")
        except OSError as e:
            QMessageBox.warning(self, "Could not save report", str(e))
            return
        self.source_status.setText(f"Report saved to {path}")

    def _save_history(self):
        if not self._current:
            return
        try:
            history.save(self._current)
        except OSError as e:
            QMessageBox.warning(self, "Could not save history", str(e))
            return
        self.save_btn.setText("Saved")
        self.save_btn.setEnabled(False)
        self._refresh_history()

    def _refresh_history(self):
        self._history = list(reversed(history.load()))
        self.history_table.setRowCount(0)
        self.history_table.setRowCount(len(self._history))
        for i, d in enumerate(self._history):
            try:
                when = datetime.fromisoformat(d["timestamp"]).astimezone().strftime("%Y-%m-%d %H:%M")
            except (KeyError, TypeError, ValueError):
                when = "?"
            values = (when, str(d.get("risk_level", "?")).capitalize(), str(d.get("total_points", "?")),
                      breakable(str(d.get("from", ""))) or "(none)", str(d.get("subject", "")) or "(none)")
            for j, v in enumerate(values):
                self.history_table.setItem(i, j, QTableWidgetItem(v))
        self.history_table.setVisible(bool(self._history))
        self.history_area.hide()
        self.history_note.setText(
            "Select a saved result to see its findings." if self._history
            else "Nothing saved yet. Analyze an email, then choose Save to history.")
        self.history_note.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)

    def _show_history_detail(self):
        rows = self.history_table.selectionModel().selectedRows()
        self.history_area.setVisible(bool(rows))
        if not rows:
            return
        clear_layout(self.history_col)
        hits = self._history[rows[0].row()].get("hits") or []
        for h in sorted(hits, key=lambda h: -int(h.get("points", 0))):
            self.history_col.addWidget(FindingCard(
                str(h.get("rule_id", "")), int(h.get("points", 0)),
                str(h.get("description", "")), str(h.get("evidence", ""))))
        if not hits:
            self.history_col.addWidget(label("No rules were triggered.", "muted"))
        self.history_col.addStretch(1)


def run():
    import sys
    app = QApplication(sys.argv)
    app.setStyle("Fusion")  # same look on every OS; the stylesheet builds on it
    win = MainWindow()
    win.show()
    sys.exit(app.exec())
