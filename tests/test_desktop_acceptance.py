"""Drive the Qt client, scanner, subprocess tools and optional public APIs end to end."""

import json
import os
from pathlib import Path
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


def choose_command(window, name):
    window.select_page(3)
    window.tools.search.setText(name)
    for index in range(window.tools.commands.count()):
        if window.tools.commands.item(index).text() == name:
            window.tools.commands.setCurrentRow(index)
            break
    assert window.tools.command == tuple(name.split())
    return window.tools


def test_real_tool_validation_and_sarif(desktop):
    tools = choose_command(desktop, "review-sarif")
    source = Path(__file__).parent / "fixtures" / "external_sarif" / "bandit.sarif"
    tools.editors["path"].setText(str(source))
    tools.editors["max_entries"].setText("bad")
    tools.start.click()
    assert not tools.running
    assert tools.editors["max_entries"].property("invalid") is True
    tools.editors["max_entries"].setText("10")
    tools.start.click()
    wait_for(lambda: not tools.running)
    assert tools.status.text() == "Polecenie zakończone", tools.output.toPlainText()
    assert tools.output.toPlainText()


def test_real_batch_history_and_pdf(desktop, tmp_path):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QFileDialog

    desktop.select_page(2)
    wait_for(lambda: desktop.task is None)
    assert desktop.history.table.rowCount() == 0
    tools = choose_command(desktop, "scan-batch")
    sources = []
    for name in ("first.py", "second.py"):
        source = tmp_path / name
        source.write_text("answer = 42\n", encoding="utf-8")
        sources.append(str(source))
    tools.editors["targets"].setPlainText("\n".join(sources))
    batch = desktop.history.root / "actual-batch"
    tools.editors["output_dir"].setText(str(batch))
    tools.start.click()
    wait_for(lambda: not tools.running)
    assert tools.status.text() == "Polecenie zakończone", tools.output.toPlainText()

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


def test_real_local_training_tool(desktop, tmp_path):
    tools = choose_command(desktop, "campaign-demo")
    tools.editors["scenario"].setText("email_training")
    report = tmp_path / "rehearsal.json"
    tools.editors["output"].setText(str(report))
    tools.start.click()
    wait_for(lambda: not tools.running)
    assert tools.status.text() == "Polecenie zakończone", tools.output.toPlainText()
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload


def test_real_mcp_stdio_from_desktop(desktop, tmp_path):
    from PySide6.QtCore import QProcess
    from PySide6.QtWidgets import QApplication

    tools = choose_command(desktop, "agent mcp serve")
    tools.editors["root"].setText(str(tmp_path))
    tools.copy_mcp.click()
    config = json.loads(QApplication.clipboard().text())["mcpServers"]["ai-threat-lab"]
    assert config["args"][-2:] == ["--root", str(tmp_path)]
    tools.start.click()
    wait_for(lambda: tools.process.state() == QProcess.ProcessState.Running)
    for request in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ):
        tools.input.setText(json.dumps(request))
        tools.input.returnPressed.emit()
    wait_for(lambda: "security_capabilities" in tools.output.toPlainText())
    tools.process.closeWriteChannel()
    wait_for(lambda: not tools.running)
    responses = [json.loads(line) for line in tools.output.toPlainText().splitlines()]
    assert responses[0]["result"]["protocolVersion"] == "2025-06-18"
    assert any(row["name"] == "security_scan" for row in responses[1]["result"]["tools"])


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
