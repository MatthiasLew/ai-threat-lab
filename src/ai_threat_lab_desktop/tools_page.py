"""Fixed, offline diagnostics available from the desktop Tools tab."""

import codecs
import json
import os
import sys
from pathlib import Path
from types import MappingProxyType

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QSplitter,
    QWidget,
)

from .pages import page_heading, page_layout
from .widgets import button, label, notice, panel

# Tuples are complete argv, including any required safety-relevant options.
OFFLINE_TOOLS = MappingProxyType({
    ("--version",): "Pokaż wersję programu.",
    ("doctor", "--installation"): "Sprawdź lokalną instalację programu.",
    ("setup-check",): "Sprawdź lokalny stan konfiguracji i zakres dalszej weryfikacji.",
})
BLOCKED = (
    "Narzędzia działają offline. Dostępne są wyłącznie zatwierdzone polecenia lokalne. "
    "Polecenia sieciowe, płatne i wymagające poświadczeń są zablokowane."
)
_CLI_ENTRY = (
    "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
    "runpy.run_module('ai_threat_lab',run_name='__main__',alter_sys=True)"
)


def offline_process_environment() -> QProcessEnvironment:
    """Pass only OS data required to start Python, without provider or Python settings."""
    env = QProcessEnvironment()
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        env.insert("SystemRoot", root)
        # Qt may otherwise copy PATH from the parent on Windows.
        env.insert("PATH", str(Path(root) / "System32"))
    return env


def setup_status(output: str) -> str:
    """Describe a completed local preflight without claiming provider readiness."""
    try:
        report = json.loads(output)
    except json.JSONDecodeError:
        report = None
    if isinstance(report, dict) and report.get("mode") == "local_setup_check":
        status = report.get("status")
        if status == "configuration_needed":
            return "Sprawdzono lokalnie: konfiguracja wymaga uzupełnienia. Usługi niezweryfikowane."
        if status == "local_configuration_valid":
            return "Konfiguracja poprawna lokalnie. Usługi niezweryfikowane."
        if status == "installation_inconsistent":
            return "Sprawdzono lokalnie: instalacja niespójna. Usługi niezweryfikowane."
    return "Nie można potwierdzić wyniku diagnostyki. Usługi niezweryfikowane."


class ToolsPage(QWidget):
    """Run a fixed diagnostic command and display its output."""

    def __init__(self) -> None:
        super().__init__()
        self.command: tuple[str, ...] | None = None
        self.active_command: tuple[str, ...] | None = None
        self.process = QProcess(self)
        python = Path(sys.executable)
        self.python = str(python.with_name("python.exe")
                          if python.name.lower() == "pythonw.exe" else python)
        self.process.setProcessEnvironment(offline_process_environment())
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.process.started.connect(self.process.closeWriteChannel)
        self.process.readyReadStandardOutput.connect(self.read_output)
        self.process.finished.connect(self.finished)
        self.process.errorOccurred.connect(self.process_error)
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        layout = page_layout(self)
        layout.addLayout(page_heading("Narzędzia", BLOCKED))
        split = QSplitter()
        split.setChildrenCollapsible(False)
        catalog_panel, catalog_layout = panel(14)
        catalog_panel.setMinimumWidth(220)
        self.search = QLineEdit()
        self.search.setAccessibleName("Szukaj narzędzia")
        self.search.setPlaceholderText("Szukaj diagnostyki")
        catalog_layout.addWidget(self.search)
        self.commands = QListWidget()
        self.commands.setAccessibleName("Polecenia")
        catalog_layout.addWidget(self.commands, 1)
        split.addWidget(catalog_panel)

        tool_panel, tool_layout = panel(14)
        self.title = label(role="heading")
        self.description = label(role="muted", wrap=True)
        tool_layout.addWidget(self.title)
        tool_layout.addWidget(self.description)
        actions = QHBoxLayout()
        self.status = label(role="muted", wrap=True)
        self.start = button("Uruchom", "primary", "play")
        self.stop = button("Przerwij")
        self.stop.setEnabled(False)
        actions.addWidget(self.status, 1)
        actions.addWidget(self.stop)
        actions.addWidget(self.start)
        tool_layout.addLayout(actions)
        self.error = label(wrap=True)
        self.error.hide()
        tool_layout.addWidget(self.error)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setAccessibleName("Wynik polecenia")
        self.output.setPlaceholderText("Wynik uruchomionego polecenia")
        self.output.setMaximumBlockCount(4000)
        tool_layout.addWidget(self.output, 1)
        split.addWidget(tool_panel)
        split.setSizes([255, 705])
        layout.addWidget(split, 1)
        self.search.textChanged.connect(self.filter_commands)
        self.commands.currentItemChanged.connect(self.choose_command)
        self.start.clicked.connect(self.run_command)
        self.stop.clicked.connect(self.stop_command)
        self.filter_commands()

    @property
    def running(self) -> bool:
        return self.process.state() != QProcess.ProcessState.NotRunning

    def filter_commands(self) -> None:
        previous = self.command
        query = self.search.text().strip().casefold()
        self.commands.clear()
        selected = 0
        for command, description in OFFLINE_TOOLS.items():
            name = " ".join(command)
            if query not in (name + " " + description).casefold():
                continue
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, command)
            self.commands.addItem(item)
            if command == previous:
                selected = self.commands.count() - 1
        if self.commands.count():
            self.commands.setCurrentRow(selected)

    def choose_command(self, item, _previous) -> None:
        self.command = tuple(item.data(Qt.ItemDataRole.UserRole)) if item else None
        self.start.setEnabled(self.command in OFFLINE_TOOLS)
        notice(self.error, "")
        if self.command not in OFFLINE_TOOLS:
            self.title.setText("Brak pasujących narzędzi")
            self.description.setText(BLOCKED)
            return
        self.title.setText(" ".join(self.command))
        self.description.setText(OFFLINE_TOOLS[self.command])

    def run_command(self) -> None:
        if self.running:
            return
        # Check the entire argv again at the execution boundary.
        if self.command not in OFFLINE_TOOLS:
            notice(self.error, BLOCKED, "error")
            return
        self.active_command = self.command
        notice(self.error, "")
        self.output.clear()
        self.decoder.reset()
        self.set_running(True)
        package_root = str(Path(__file__).resolve().parents[1])
        self.process.start(
            self.python, ["-I", "-B", "-X", "utf8", "-u", "-c", _CLI_ENTRY,
                          package_root, *self.active_command],
        )

    def set_running(self, running: bool) -> None:
        self.commands.setEnabled(not running)
        self.search.setEnabled(not running)
        self.start.setEnabled(not running and self.command in OFFLINE_TOOLS)
        self.stop.setEnabled(running)
        if running:
            self.status.setText("Polecenie w toku…")

    def stop_command(self) -> None:
        if self.running:
            self.process.kill()

    def append_output(self, text: str) -> None:
        self.output.moveCursor(QTextCursor.MoveOperation.End)
        self.output.insertPlainText(text)

    def read_output(self) -> None:
        self.append_output(self.decoder.decode(bytes(self.process.readAllStandardOutput())))

    def finished(self, exit_code, exit_status) -> None:
        self.read_output()
        self.append_output(self.decoder.decode(b"", final=True))
        self.set_running(False)
        if exit_status == QProcess.ExitStatus.CrashExit:
            self.status.setText("Polecenie przerwane")
        elif exit_code != 0:
            self.status.setText(f"Kod zakończenia {exit_code} · sprawdź wynik")
        elif self.active_command == ("setup-check",):
            self.status.setText(setup_status(self.output.toPlainText()))
        else:
            self.status.setText("Polecenie zakończone")
        self.active_command = None

    def process_error(self, error) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self.active_command = None
            self.set_running(False)
            self.status.clear()
            notice(self.error, self.process.errorString(), "error")
