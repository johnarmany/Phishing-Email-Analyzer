# Runs without a display; skipped when PySide6 is not installed.
import os
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication, QLabel
from analyzer import history
from gui.main_window import SAMPLES, MainWindow


@pytest.fixture
def win(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(tmp_path))
    monkeypatch.setattr(history, "DEFAULT_PATH", tmp_path / "history.json")
    monkeypatch.setattr("gui.main_window.QSettings",
                        lambda *a: QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat))
    w = MainWindow()
    yield w
    w.close()
    app.processEvents()


def test_starts_empty(win):
    assert not win.analyze_btn.isEnabled()
    assert not win.export_btn.isEnabled()


def test_analyze_save_and_history(win):
    win._open_path(SAMPLES / "phishing_sample.eml")
    assert win.risk_label.text() == "Critical risk"
    assert win.export_btn.isEnabled()
    assert win.url_table.rowCount() == len(win._current.parsed.urls)
    win._save_history()
    assert win.history_table.rowCount() == 1
    win.history_table.selectRow(0)
    assert win.history_col.count() > 1


def test_legacy_charset_file_is_parsed_from_bytes(win, tmp_path):
    f = tmp_path / "a.eml"
    f.write_bytes("From: a <a@x.example>\nContent-Type: text/plain; charset=windows-1256\n\nعزيزي".encode("windows-1256"))
    win._open_path(f)
    assert win._current.parsed.body_plain == "عزيزي"


def test_editing_marks_result_stale(win):
    win._open_path(SAMPLES / "benign_newsletter.eml")
    win.input_edit.insertPlainText("x")
    assert "Analyze again" in win.source_status.text()


def test_email_content_is_never_rich_text(win):
    win.input_edit.setPlainText("From: \"<img src=x>\" <a@x.example>\nSubject: <b>hi</b>\n\npassword")
    win._analyze()
    assert all(w.textFormat() == Qt.TextFormat.PlainText for w in win.findChildren(QLabel))


def _wait(win):
    from PySide6.QtTest import QTest
    for _ in range(100):
        if win._worker is None:
            return
        QTest.qWait(20)
    raise AssertionError("domain check did not finish")


def test_domain_check_updates_score_once(win, monkeypatch):
    from analyzer import domain_check as dc
    monkeypatch.setattr(dc, "check_domain", lambda d: dc.DomainInfo(d, registered=False, whois_checked="x"))
    win.input_edit.setPlainText("From: a <a@s.com>\nAuthentication-Results: x; spf=pass\n\nhi")
    win._analyze()
    assert win._current.total_points == 0
    for _ in range(2):
        win._check_domain()
        _wait(win)
    assert win._current.total_points == 30
    win.domain_box.setEditText("facebook.com")  # not in the email: shown, not scored
    win._check_domain()
    _wait(win)
    assert win._current.total_points == 30
    win._analyze()
    assert win._current.total_points == 0


def test_domain_error_does_not_block_the_app(win):
    win._open_path(SAMPLES / "phishing_sample.eml")
    win._check_domain()  # .example: rejected before any lookup
    _wait(win)
    assert win.domain_btn.isEnabled()
    assert win._current.total_points == 130


def test_answer_for_a_previous_email_is_dropped(win, monkeypatch):
    from analyzer import domain_check as dc
    monkeypatch.setattr(dc, "check_domain", lambda d: dc.DomainInfo(d, registered=False))
    win.input_edit.setPlainText("From: a <a@s.com>\nAuthentication-Results: x; spf=pass\n\nhi")
    win._analyze()
    win._check_domain()
    win._analyze()
    _wait(win)
    assert win._current.total_points == 0
