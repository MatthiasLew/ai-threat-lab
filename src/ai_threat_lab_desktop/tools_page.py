"""Desktop forms backed by the existing CLI argument definitions."""

import argparse
import codecs
import json
import sys
from pathlib import Path

from PySide6.QtCore import QProcess, Qt, Signal
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QSplitter,
    QWidget,
)

from ai_threat_lab.agent_cli import build_parser as build_agent_parser
from ai_threat_lab.cli import build_parser
from ai_threat_lab.dependency_paths import linked
from ai_threat_lab.models import ValidationError
from ai_threat_lab.path_utils import clean_user_path

from .pages import field, page_heading, page_layout, scroll_area
from .widgets import ComboBox, button, label, notice, panel

INTERACTIVE = {
    ("menu",), ("console",), ("interactive",), ("training-run",), ("agent", "mcp", "serve"),
}
DIRECTORY_FIELDS = {
    "root", "download_dir", "bundle", "batch", "source_root", "baseline",
    "run", "previous", "current",
}
MCP_COMMAND = ("agent", "mcp", "serve")
REPORT_COMMANDS = {
    ("scan",), ("scan-batch",), ("inspect",), ("console",), ("menu",), ("agent", "scan"),
}


class ToolFieldError(ValidationError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def command_catalog() -> dict[tuple[str, ...], tuple[str, tuple[argparse.Action, ...]]]:
    """Keep the CLI parser as the source of truth for available actions and options."""
    catalog = {}

    def visit(parser, prefix=(), help_text=""):
        subcommands = next(
            (action for action in parser._actions
             if isinstance(action, argparse._SubParsersAction)),
            None,
        )
        if subcommands is None:
            fields = tuple(action for action in parser._actions if action.dest != "help")
            catalog[prefix] = (help_text, fields)
            return
        descriptions = {entry.dest: entry.help for entry in subcommands._choices_actions}
        for name, child in subcommands.choices.items():
            description = descriptions.get(name, help_text)
            visit(child, (*prefix, name), description)

    visit(build_parser())
    catalog.pop(("agent",))
    visit(build_agent_parser(), ("agent",), "Lokalna operacja agenta i dowody z audytu")
    catalog[("--version",)] = ("Pokaż wersję programu", ())
    return catalog


def command_arguments(
    command: tuple[str, ...], actions: tuple[argparse.Action, ...], values: dict,
    config: str = "",
) -> list[str]:
    flags = []
    positional = []
    for action in actions:
        value = values.get(action.dest)
        if action.nargs == 0:
            if value:
                flags.append(action.option_strings[-1])
            continue
        multiple = isinstance(action, argparse._AppendAction) or action.nargs in ("+", "*")
        words = (value or "").splitlines() if multiple else [value or ""]
        normalize = clean_user_path if action.type is Path else str.strip
        words = [word for item in words if (word := normalize(item))]
        name = action.option_strings[-1] if action.option_strings else action.dest
        if action.required and not words and action.nargs != "?":
            raise ToolFieldError(action.dest, f"Uzupełnij pole {name}.")
        for word in words:
            try:
                parsed = action.type(word) if action.type else word
            except (TypeError, ValueError, argparse.ArgumentTypeError) as error:
                expected = "Podaj liczbę całkowitą." if action.type is int else "Sprawdź format."
                raise ToolFieldError(action.dest, f"Pole {name}: {expected}") from error
            if action.choices and parsed not in action.choices:
                raise ToolFieldError(action.dest, f"Wybierz dostępną wartość pola {name}.")
        if action.option_strings:
            flags.extend(f"{action.option_strings[-1]}={word}" for word in words)
        else:
            positional.extend(words)
    if any(value.startswith("-") for value in positional):
        flags.append("--")
    config = clean_user_path(config)
    global_options = [f"--config={config}"] if config else []
    return [*global_options, *command, *flags, *positional]


class ToolsPage(QWidget):
    """Choose one supported command, fill in arguments, and read its output."""

    reports_changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.catalog = command_catalog()
        self.editors = {}
        self.command = None
        self.process = QProcess(self)
        python = Path(sys.executable)
        self.python = str(python.with_name("python.exe")
                          if python.name.lower() == "pythonw.exe" else python)
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.process.started.connect(self.started)
        self.process.readyReadStandardOutput.connect(self.read_output)
        self.process.finished.connect(self.finished)
        self.process.errorOccurred.connect(self.process_error)
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        layout = page_layout(self)
        layout.addLayout(page_heading(
            "Narzędzia", "Wybierz funkcję terminalową i podaj parametry w formularzu.",
        ))
        split = QSplitter()
        split.setChildrenCollapsible(False)
        catalog_panel, catalog_layout = panel(14)
        catalog_panel.setMinimumWidth(220)
        self.search = QLineEdit()
        self.search.setAccessibleName("Szukaj narzędzia")
        self.search.setPlaceholderText("Szukaj, np. SARIF lub AI")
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
        self.form = QFormLayout()
        self.form.setContentsMargins(4, 4, 8, 4)
        self.form.setVerticalSpacing(8)
        self.form.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.form_widget = QWidget()
        self.form_widget.setLayout(self.form)
        options = scroll_area(self.form_widget)
        options.setMinimumHeight(124)
        tool_layout.addWidget(options, 2)
        actions = QHBoxLayout()
        self.status = label(role="muted", wrap=True)
        self.start = button("Uruchom", "primary", "play")
        self.copy_mcp = button("Kopiuj konfigurację MCP")
        self.copy_mcp.hide()
        self.stop = button("Przerwij")
        self.stop.setEnabled(False)
        actions.addWidget(self.status, 1)
        actions.addWidget(self.copy_mcp)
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
        tool_layout.addWidget(self.output, 3)
        self.input = QLineEdit()
        self.input.setAccessibleName("Odpowiedź na pytanie programu")
        self.input.setPlaceholderText("Wpisz odpowiedź i naciśnij Enter")
        self.input.hide()
        tool_layout.addWidget(self.input)
        split.addWidget(tool_panel)
        split.setSizes([255, 705])
        layout.addWidget(split, 1)
        self.search.textChanged.connect(self.filter_commands)
        self.commands.currentItemChanged.connect(self.choose_command)
        self.start.clicked.connect(self.run_command)
        self.copy_mcp.clicked.connect(self.copy_mcp_config)
        self.stop.clicked.connect(self.stop_command)
        self.input.returnPressed.connect(self.send_line)
        self.filter_commands()

    @property
    def running(self) -> bool:
        return self.process.state() != QProcess.ProcessState.NotRunning

    def filter_commands(self) -> None:
        previous = self.command or ("doctor",)
        query = self.search.text().strip().casefold()
        self.commands.clear()
        selected = 0
        for command in sorted(self.catalog):
            name = " ".join(command)
            description, _ = self.catalog[command]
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
        while self.form.rowCount():
            self.form.removeRow(0)
        self.editors.clear()
        self.config = None
        self.start.setEnabled(item is not None)
        self.copy_mcp.setVisible(self.command == MCP_COMMAND)
        notice(self.error, "")
        if self.command is None:
            self.title.setText("Brak pasujących narzędzi")
            self.description.clear()
            return
        description, actions = self.catalog[self.command]
        self.title.setText(" ".join(self.command))
        self.description.setText(description)
        for action in actions:
            self.add_argument(action)
        if self.command[0] not in {"agent", "--version"}:
            self.config = QLineEdit()
            self.config.setPlaceholderText("Opcjonalny plik konfiguracji dostawców JSON")
            self.form.addRow(field("Konfiguracja (--config)", self.config), self.path_input(
                self.config, "config",
            ))

    def add_argument(self, action: argparse.Action) -> None:
        name = action.option_strings[-1] if action.option_strings else action.dest
        title = f"{name} *" if action.required and action.nargs != "?" else name
        multiple = isinstance(action, argparse._AppendAction) or action.nargs in ("+", "*")
        if action.nargs == 0:
            editor = QCheckBox()
            editor.setMinimumHeight(25)
            widget = editor
        elif action.choices:
            editor = ComboBox()
            editor.setMinimumHeight(36)
            if not action.required:
                editor.addItem("Domyślna wartość", "")
            for value in action.choices:
                editor.addItem(str(value), str(value))
            widget = editor
        else:
            editor = QPlainTextEdit() if multiple else QLineEdit()
            if multiple:
                editor.setPlaceholderText("Jedna wartość na wiersz")
                editor.setFixedHeight(58)
            else:
                editor.setMinimumHeight(36)
                if action.default is not None and action.default != argparse.SUPPRESS:
                    editor.setPlaceholderText(str(action.default))
            widget = self.path_input(editor, action.dest) if action.type is Path else editor
        if action.help and action.help != argparse.SUPPRESS:
            editor.setToolTip(action.help)
        self.editors[action.dest] = editor
        if isinstance(editor, (QLineEdit, QPlainTextEdit)):
            editor.textChanged.connect(lambda: self.clear_argument_error(editor))
        self.form.addRow(field(title, editor), widget)

    def path_input(self, editor, name: str) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(editor, 1)
        browse = button("Wybierz…", glyph="folder")
        browse.setMinimumHeight(36)
        browse.clicked.connect(lambda: self.pick_path(editor, name))
        layout.addWidget(browse)
        return row

    def pick_path(self, editor, name: str) -> None:
        options = QFileDialog.Option.DontUseNativeDialog
        if name in DIRECTORY_FIELDS:
            selected = QFileDialog.getExistingDirectory(self, "Wybierz katalog", options=options)
        elif name in {"output", "output_dir"} or (
            name == "key_file" and self.command == ("training-event-keygen",)
        ):
            selected, _ = QFileDialog.getSaveFileName(
                self, "Podaj ścieżkę zapisu", options=options,
            )
        else:
            selected, _ = QFileDialog.getOpenFileName(self, "Wybierz plik", options=options)
        if selected and isinstance(editor, QPlainTextEdit):
            editor.appendPlainText(selected)
        elif selected:
            editor.setText(selected)

    def argument_value(self, editor):
        if isinstance(editor, QCheckBox):
            return editor.isChecked()
        if isinstance(editor, ComboBox):
            return editor.currentData()
        if isinstance(editor, QPlainTextEdit):
            return editor.toPlainText()
        return editor.text()

    def clear_argument_error(self, editor) -> None:
        if editor.property("invalid"):
            self.mark_invalid(editor, False)
            notice(self.error, "")

    @staticmethod
    def mark_invalid(editor, invalid: bool) -> None:
        editor.setProperty("invalid", invalid)
        editor.style().unpolish(editor)
        editor.style().polish(editor)
        editor.update()

    def show_argument_error(self, error: ValidationError) -> None:
        if isinstance(error, ToolFieldError):
            editor = self.editors[error.field]
            self.mark_invalid(editor, True)
            editor.setFocus()
        notice(self.error, str(error), "error")

    def copy_mcp_config(self) -> None:
        raw = clean_user_path(self.editors["root"].text())
        root = Path(raw).expanduser().absolute()
        if not raw or linked(root) or not root.is_dir():
            self.show_argument_error(ToolFieldError("root", "Wybierz istniejący katalog projektu."))
            return
        args = ["-m", "ai_threat_lab", *MCP_COMMAND, "--root", str(root)]
        config = {"mcpServers": {"ai-threat-lab": {"command": self.python, "args": args}}}
        QApplication.clipboard().setText(json.dumps(config, indent=2, ensure_ascii=False))
        notice(self.error, "")
        self.status.setText("Skopiowano konfigurację MCP.")

    def run_command(self) -> None:
        if self.command is None or self.running:
            return
        try:
            values = {key: self.argument_value(editor) for key, editor in self.editors.items()}
            args = command_arguments(
                self.command, self.catalog[self.command][1], values,
                self.config.text() if self.config else "",
            )
        except ValidationError as error:
            self.show_argument_error(error)
            return
        notice(self.error, "")
        self.output.clear()
        self.decoder.reset()
        self.set_running(True)
        self.process.start(self.python, ["-X", "utf8", "-u", "-m", "ai_threat_lab", *args])

    def set_running(self, running: bool) -> None:
        self.commands.setEnabled(not running)
        self.search.setEnabled(not running)
        self.start.setEnabled(not running and self.command is not None)
        self.copy_mcp.setEnabled(not running)
        self.stop.setEnabled(running)
        self.form_widget.setEnabled(not running)
        self.input.setVisible(running and self.command in INTERACTIVE)
        if running:
            self.status.setText("Polecenie w toku…")

    def started(self) -> None:
        if self.command not in INTERACTIVE:
            self.process.closeWriteChannel()
        else:
            self.input.setFocus()

    def send_line(self) -> None:
        if self.running and self.command in INTERACTIVE:
            self.process.write((self.input.text() + "\n").encode("utf-8"))
            self.input.clear()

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
        elif exit_code == 0:
            self.status.setText("Polecenie zakończone")
        else:
            self.status.setText(f"Kod zakończenia {exit_code} · sprawdź wynik")
        if self.command in REPORT_COMMANDS:
            self.reports_changed.emit()

    def process_error(self, error) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self.set_running(False)
            self.status.clear()
            notice(self.error, self.process.errorString(), "error")
