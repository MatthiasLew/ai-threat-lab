"""Windows CI exercises these offline Tools paths with real Qt and no Qt skips."""

import json
import os
import socket
from time import monotonic, sleep

import pytest

try:
    from PySide6.QtCore import QProcess
    from PySide6.QtWidgets import QApplication

    from ai_threat_lab_desktop.tools_page import BLOCKED, ToolsPage, setup_status
except ModuleNotFoundError as exc:
    if exc.name != "PySide6" or os.environ.get("THREAT_LAB_REQUIRE_DESKTOP_TESTS") == "1":
        raise
    pytest.skip("Desktop extra is not installed", allow_module_level=True)


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    widget = ToolsPage()
    yield widget
    if widget.running:
        widget.process.kill()
        assert widget.process.waitForFinished(3000)
    widget.close()
    app.processEvents()


@pytest.mark.parametrize("command", [
    ("unknown-tool",),
    ("doctor",),
    ("setup-check", "--ai-config", "settings.json"),
    ("--config=settings.json", "--version"),
    ("ai-review", "--dry-run"),
    ("audit", "--network"),
    ("scanner", "run"),
    ("agent", "mcp", "serve"),
])
def test_unapproved_argv_never_launches(tools, command, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unapproved command started a process or opened a socket")

    monkeypatch.setattr(tools.process, "start", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    tools.command = command
    tools.run_command()
    assert tools.error.text() == BLOCKED
    assert not tools.running


@pytest.mark.parametrize(("search", "command", "expected"), [
    ("--version", ("--version",), "AI Threat Lab"),
    ("doctor", ("doctor", "--installation"), "distribution_version"),
    ("setup-check", ("setup-check",), "configuration_needed"),
])
def test_offline_tools_through_gui(tools, search, command, expected):
    tools.search.setText(search)
    assert tools.command == command
    completed = []
    tools.process.finished.connect(lambda code, status: completed.append((code, status)))
    tools.start.click()
    deadline = monotonic() + 10
    while not completed and monotonic() < deadline:
        QApplication.processEvents()
        sleep(0.01)
    assert completed == [(0, QProcess.ExitStatus.NormalExit)], tools.error.text()
    assert expected in tools.output.toPlainText()
    if command == ("setup-check",):
        report = json.loads(tools.output.toPlainText())
        assert not report["network_called"]
        assert not report["credentials_inspected"]
        assert not report["live_ready"]
        assert "wymaga uzupełnienia" in tools.status.text()


@pytest.mark.parametrize(("state", "expected"), [
    ("configuration_needed", "wymaga uzupełnienia"),
    ("local_configuration_valid", "poprawna lokalnie"),
    ("installation_inconsistent", "instalacja niespójna"),
    ("unknown", "Nie można potwierdzić"),
])
def test_setup_status_is_local_only(state, expected):
    report = json.dumps({"mode": "local_setup_check", "status": state})
    message = setup_status(report)
    assert expected in message
    assert "Usługi niezweryfikowane" in message


def test_child_environment_has_only_os_requirements():
    from ai_threat_lab_desktop.tools_page import offline_process_environment

    env = offline_process_environment()
    assert {key.casefold() for key in env.keys()} <= {"systemroot", "path"}
