"""Drive the Qt client, scanner, subprocess tools and optional public APIs end to end."""

import json
import os
from time import monotonic, sleep

import pytest

from ai_threat_lab.scan_bundle import read_bundle


@pytest.fixture
def desktop(tmp_path):
    widgets = pytest.importorskip("PySide6.QtWidgets")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from ai_threat_lab_desktop.app import MainWindow
    from ai_threat_lab_desktop.widgets import apply_theme

    app = widgets.QApplication.instance() or widgets.QApplication([])
    apply_theme(app)
    window = MainWindow(tmp_path / "reports")
    window.show()
    yield window
    if window.tools.running:
        window.tools.process.closeWriteChannel()
        wait_for(lambda: not window.tools.running)
    assert window.task is None
    window.close()


def wait_for(predicate, timeout=15):
    from PySide6.QtWidgets import QApplication

    deadline = monotonic() + timeout
    while not predicate() and monotonic() < deadline:
        QApplication.processEvents()
        sleep(0.01)
    assert predicate()


def configure_target(window, mode, target):
    window.select_page(0)
    window.audit.mode.setCurrentIndex(window.audit.mode.findData(mode))
    window.audit.target.setText(str(target))


def completed_bundle(window, previous=None):
    wait_for(lambda: window.task is None, 60)
    assert window.results.run_dir, window.audit.message.text()
    assert window.results.run_dir != previous, window.audit.message.text()
    assert window.views.currentIndex() == 1
    assert not window.results.failed_components, window.results.details.toPlainText()
    return read_bundle(window.results.run_dir)


def test_real_local_file_collectors(desktop, tmp_path):
    code = tmp_path / "sample.py"
    code.write_text("answer = 42\n", encoding="utf-8")
    email = tmp_path / "sample.eml"
    email.write_text(
        "From: sender@example.org\nTo: recipient@example.org\n"
        "Subject: Sample\n\nLocal audit sample.\n",
        encoding="utf-8",
    )
    log = tmp_path / "sample.auth.jsonl"
    log.write_text(json.dumps({
        "timestamp": "2026-01-01T00:00:00Z", "account": "example", "source": "local",
        "outcome": "failure", "method": "password",
    }) + "\n", encoding="utf-8")
    html = tmp_path / "sample.html"
    html.write_text("<!doctype html><title>Local sample</title>", encoding="utf-8")

    previous = None
    for mode, target, kind in (
        ("file", code, "python_source"), ("email", email, "mail_message"),
        ("logs", log, "authentication_log"), ("other", html, "html_document"),
    ):
        configure_target(desktop, mode, target)
        desktop.audit.start.click()
        bundle = completed_bundle(desktop, previous)
        assert bundle["manifest"]["scope"]["target_kind"] == kind
        previous = desktop.results.run_dir


def test_real_native_project_options_and_baseline(desktop, tmp_path):
    project = tmp_path / "project"
    component = project / "nested"
    component.mkdir(parents=True)
    (component / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
    configure_target(desktop, "project", project)
    desktop.audit.advanced.setChecked(True)
    desktop.audit.recursive.setChecked(True)
    desktop.audit.report_language.setCurrentIndex(desktop.audit.report_language.findData("en"))
    desktop.audit.start.click()
    bundle = completed_bundle(desktop)
    assert desktop.loaded_results["language"] == "en"
    packages = bundle["documents"]["dependency-inventory.json"]["packages"]
    assert any(item["name"] == "requests" for item in packages)

    previous = desktop.results.run_dir
    desktop.select_page(0)
    desktop.audit.baseline.setText(str(previous))
    desktop.audit.start.click()
    bundle = completed_bundle(desktop, previous)
    assert bundle["documents"]["comparison.json"]["comparable"]


def test_real_batch_history_and_pdf(desktop, tmp_path):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QFileDialog

    desktop.select_page(2)
    wait_for(lambda: desktop.task is None)
    assert desktop.history.table.rowCount() == 0
    from ai_threat_lab.batch_scan import run_batch

    sources = []
    for name in ("first.py", "second.py"):
        source = tmp_path / name
        source.write_text("answer = 42\n", encoding="utf-8")
        sources.append(str(source))
    batch = desktop.history.root / "actual-batch"
    run_batch(sources, batch)
    desktop.history_loaded = False

    desktop.select_page(2)
    wait_for(lambda: desktop.task is None)
    desktop.history.table.selectRow(0)
    desktop.history.open.click()
    wait_for(lambda: desktop.task is None)
    assert desktop.results.run_dir == batch
    assert desktop.loaded_results["origin"] == "verified_batch"
    report_file = tmp_path / "batch.pdf"

    def select_file():
        dialog = QApplication.activeModalWidget()
        if isinstance(dialog, QFileDialog):
            dialog.selectFile(str(report_file))
            dialog.accept()
            select_timer.stop()

    def close_confirmation():
        dialog = QApplication.activeModalWidget()
        if dialog and dialog.windowTitle() in {"Raport zapisany", "Operacja nie powiodła się"}:
            dialog.accept()
            confirmation_timer.stop()

    select_timer = QTimer(desktop)
    select_timer.timeout.connect(select_file)
    select_timer.start(20)
    confirmation_timer = QTimer(desktop)
    confirmation_timer.timeout.connect(close_confirmation)
    confirmation_timer.start(20)
    try:
        desktop.results.export.click()
        wait_for(lambda: desktop.task is None)
    finally:
        select_timer.stop()
        confirmation_timer.stop()
    assert report_file.read_bytes().startswith(b"%PDF")


def confirm_live(window):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QMessageBox

    def accept():
        dialog = QApplication.activeModalWidget()
        if isinstance(dialog, QMessageBox) and dialog.windowTitle() == "Zgoda na połączenie":
            next(button for button in dialog.buttons() if button.text() == "Zezwól raz").click()
            timer.stop()

    timer = QTimer(window)
    timer.timeout.connect(accept)
    timer.start(20)
    return timer


@pytest.mark.skipif(
    os.environ.get("THREAT_LAB_DESKTOP_LIVE_PUBLIC") != "1",
    reason="Public HTTPS, DNS, GitHub and OSV run only with explicit test opt-in",
)
@pytest.mark.parametrize(("mode", "target", "module"), (
    ("website", "https://www.iana.org/", "target_assessment"),
    ("domain", "example.com", "target_assessment"),
    ("github", "octocat/Hello-World", "target_assessment"),
    ("project", "", "dependency_advisories"),
))
def test_real_public_audit_from_desktop(desktop, tmp_path, mode, target, module):
    if mode == "github" and os.environ.get("GITHUB_TOKEN"):
        pytest.skip("This public GitHub test uses an unauthenticated request")
    if mode == "project":
        project = tmp_path / "project"
        project.mkdir()
        (project / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
        target = str(project)
        desktop.audit.osv.setChecked(True)
        desktop.audit.osv_pages.setValue(2)
        desktop.audit.osv_cache.setText(str(tmp_path / "advisories.sqlite"))
    configure_target(desktop, mode, target)
    desktop.audit.profile.setCurrentIndex(desktop.audit.profile.findData("fast"))
    consent = confirm_live(desktop)
    try:
        desktop.audit.start.click()
        bundle = completed_bundle(desktop)
    finally:
        consent.stop()
    assert bundle["manifest"]["scope"]["network"]
    assert bundle["documents"]["modules.json"][module]["status"] == "partial"
    if mode == "project":
        assert bundle["manifest"]["scope"]["advisory_cache"]
        assert (tmp_path / "advisories.sqlite").is_file()
