"""Connect the desktop views to the existing audit and CLI services."""

import re
import sys
from collections.abc import Callable
from email.message import EmailMessage
from pathlib import Path

from PySide6.QtCore import QStandardPaths, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ai_threat_lab.gui_api import (
    ScanCancelled,
    ScanControl,
    ScanEvent,
    create_audit_options,
    describe_finding,
    export_audit_report,
    get_audit_history,
    get_audit_results,
    run_audit,
)
from ai_threat_lab.i18n import get_default_reports_dir
from ai_threat_lab.interactive_menu import validate_output_directory
from ai_threat_lab.models import ValidationError
from ai_threat_lab.path_utils import clean_user_path, get_unique_audit_directory
from ai_threat_lab.review_notes import canonical_digest, review_binding
from ai_threat_lab.scan_bundle import compare_bundles, read_bundle

from .explanation_diagnostics import ExplanationDiagnostics, ExplanationFailure
from .explanation_dialog import (
    choose_explanation_provider,
    configure_explanation,
    confirm_explanation,
    show_explanation_failure,
)
from .pages import LANGUAGE, MODULES, AuditPage, HistoryPage, ResultsPage, scroll_area
from .report_explanation import (
    ExplanationConfigMissing,
    ExplanationProviderRequired,
    PreparedExplanation,
    prepare_explanation,
)
from .review_notes_dialog import ReviewNoteDialog
from .targets import (
    TARGET_TYPES,
    AuditFieldError,
    network_details,
    prepare_plan,
    validate_cache_path,
)
from .tools_page import ToolsPage
from .widgets import apply_theme, button, icon, label, notice

PAGES = ("Nowy audyt", "Wyniki", "Historia", "Narzędzia")
FORMATS = {
    "PDF (*.pdf)": "pdf", "HTML (*.html)": "html",
    "JSON (*.json)": "json", "SARIF (*.sarif)": "sarif",
}
EVENTS = {
    "scan_started": "Rozpoczęto audyt…",
    "module_started": "W toku",
    "module_completed": "Zakończono",
    "module_failed": "Błąd modułu",
    "module_skipped": "Pominięto",
    "scan_publishing": "Zapisywanie raportu…",
    "scan_completed": "Zapisano audyt. Odczytywanie wyników…",
}


class Task(QThread):
    """Run a service call and hand its result back on the GUI thread."""

    scan_event = Signal(object)

    def __init__(self, owner: QWidget, work: Callable) -> None:
        super().__init__(owner)
        self.work = work
        self.result = None
        self.error: Exception | None = None
        self.on_success: Callable
        self.on_failure: Callable

    def run(self) -> None:
        try:
            self.result = self.work(self.scan_event.emit)
        except Exception as exc:
            self.error = exc


def report_directory(output: str, plan: dict) -> Path:
    target_kind = plan["target_kind"]
    target = Path(plan["target"]) if target_kind == "local_project" else None
    valid, root, error = validate_output_directory(
        output, target, LANGUAGE, target_kind=target_kind, allow_existing=True,
    )
    if not valid or root is None:
        raise AuditFieldError("output", error or "Sprawdź katalog raportów.")
    if root.exists() and not root.is_dir():
        raise AuditFieldError("output", "Wybierz katalog do zapisywania raportów.")
    return root


class MainWindow(QMainWindow):
    def __init__(self, reports_dir: Path | None = None) -> None:
        super().__init__()
        self.setWindowTitle("AI Threat Lab")
        self.setWindowIcon(icon("shield"))
        self.setMinimumSize(995, 680)
        self.resize(1240, 780)
        self.task: Task | None = None
        self.scan_control: ScanControl | None = None
        self.close_when_idle = False
        self.loaded_results: dict | None = None
        self.history_loaded = False
        reports_dir = reports_dir if reports_dir is not None else get_default_reports_dir()

        self.audit = AuditPage(reports_dir)
        self.results = ResultsPage()
        self.history = HistoryPage(reports_dir)
        self.tools = ToolsPage()
        self.views = QStackedWidget()
        self.audit_view = scroll_area(self.audit)
        self.views.addWidget(self.audit_view)
        self.views.addWidget(self.results)
        self.views.addWidget(self.history)
        self.views.addWidget(self.tools)

        central = QWidget()
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)
        shell.addWidget(self.make_sidebar())
        workspace = QVBoxLayout()
        workspace.setContentsMargins(0, 0, 0, 0)
        workspace.setSpacing(0)
        workspace.addWidget(self.make_topbar())
        workspace.addWidget(self.views, 1)
        shell.addLayout(workspace, 1)
        self.setCentralWidget(central)
        self.bind_actions()
        self.select_page(0)

    def make_sidebar(self) -> QFrame:
        rail = QFrame()
        rail.setObjectName("rail")
        rail.setFixedWidth(220)
        layout = QVBoxLayout(rail)
        layout.setContentsMargins(16, 20, 16, 18)
        layout.setSpacing(8)
        brand = QHBoxLayout()
        brand.setSpacing(10)
        emblem = QFrame()
        emblem.setObjectName("emblem")
        emblem.setFixedSize(38, 38)
        emblem_layout = QVBoxLayout(emblem)
        emblem_layout.setContentsMargins(0, 0, 0, 0)
        badge = label()
        badge.setPixmap(icon("shield").pixmap(21, 21))
        emblem_layout.addWidget(badge, alignment=Qt.AlignmentFlag.AlignCenter)
        brand.addWidget(emblem)
        brand.addWidget(label("AI Threat Lab", "brand"), 1)
        layout.addLayout(brand)
        layout.addSpacing(15)

        self.navigation = QButtonGroup(self)
        tabs = zip(PAGES, ("plus", "report", "history", "scan"), strict=True)
        for index, (text, glyph) in enumerate(tabs):
            tab = button(text, "nav", glyph)
            tab.setCheckable(True)
            self.navigation.addButton(tab, index)
            layout.addWidget(tab)
        layout.addStretch()
        return rail

    def make_topbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(58)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(34, 0, 34, 0)
        self.breadcrumb = label(role="caption")
        self.activity = label(role="caption")
        self.activity.hide()
        layout.addWidget(self.breadcrumb)
        layout.addStretch()
        layout.addWidget(self.activity)
        return bar

    def bind_actions(self) -> None:
        audit = self.audit
        self.navigation.idClicked.connect(self.select_page)
        audit.mode.currentIndexChanged.connect(self.change_target_mode)
        audit.target.textChanged.connect(lambda: self.invalidate_plan("target"))
        audit.dkim.textChanged.connect(lambda: self.invalidate_plan("dkim"))
        audit.profile.currentIndexChanged.connect(lambda: self.invalidate_plan("profile"))
        audit.limit.valueChanged.connect(lambda: self.invalidate_plan("profile"))
        audit.report_language.currentIndexChanged.connect(lambda: self.invalidate_plan("language"))
        audit.recursive.toggled.connect(lambda: self.invalidate_plan("dependencies"))
        audit.osv.toggled.connect(lambda: self.invalidate_plan("dependencies"))
        audit.osv_pages.valueChanged.connect(lambda: self.invalidate_plan("dependencies"))
        audit.output.textChanged.connect(lambda: audit.clear_field_error("output"))
        audit.baseline.textChanged.connect(lambda: audit.clear_field_error("baseline"))
        audit.osv_cache.textChanged.connect(lambda: audit.clear_field_error("osv_cache"))
        audit.browse_target.clicked.connect(self.choose_target)
        audit.save_test_eml.clicked.connect(self.save_test_eml)
        audit.explanation_example.clicked.connect(self.show_explanation_example)
        audit.browse_output.clicked.connect(self.choose_report_dir)
        audit.browse_baseline.clicked.connect(self.choose_baseline)
        audit.browse_osv_cache.clicked.connect(self.choose_osv_cache)
        audit.preview.clicked.connect(self.preview_audit)
        audit.start.clicked.connect(self.start_audit)
        audit.cancel.clicked.connect(self.cancel_audit)
        self.results.export.clicked.connect(self.export_report)
        self.results.review_note.clicked.connect(self.open_review_note)
        self.results.explain.clicked.connect(self.explain_report)
        self.results.explanation_settings.clicked.connect(
            lambda: configure_explanation(self, editing=True)
        )
        self.results.limitations.clicked.connect(self.show_limitations)
        self.history.choose.clicked.connect(self.choose_history_dir)
        self.history.refresh.clicked.connect(self.load_history)
        self.history.open.clicked.connect(self.open_history_run)
        self.history.table.cellDoubleClicked.connect(lambda *_: self.open_history_run())
        self.history.compare.clicked.connect(self.compare_history_runs)

    def select_page(self, index: int) -> None:
        self.navigation.button(index).setChecked(True)
        self.views.setCurrentIndex(index)
        self.breadcrumb.setText(f"Obszar roboczy   /   {PAGES[index]}")
        if index == 2 and not self.history_loaded and self.task is None:
            self.load_history()

    def invalidate_plan(self, field: str | None = None) -> None:
        self.audit.reset_plan()
        self.audit.clear_field_error(field)
        if self.task is None and self.audit.invalid_field is None:
            notice(self.audit.message, "")

    def change_target_mode(self) -> None:
        self.audit.update_target_type()
        self.invalidate_plan()

    def directory_dialog(self, title: str, initial: str = "") -> str:
        return QFileDialog.getExistingDirectory(
            self, title, initial,
            QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog,
        )

    def choose_target(self) -> None:
        initial = clean_user_path(self.audit.target.text())
        target_type = TARGET_TYPES[self.audit.mode.currentData()]
        if target_type.picker == "folder":
            selected = self.directory_dialog("Wybierz folder do analizy", initial)
        else:
            selected, _ = QFileDialog.getOpenFileName(
                self, "Wybierz plik do analizy", initial, target_type.filter,
                options=QFileDialog.Option.DontUseNativeDialog,
            )
        if selected:
            self.audit.target.setText(selected)

    def save_test_eml(self) -> None:
        options = QFileDialog.Option
        selected, _ = QFileDialog.getSaveFileName(
            self, "Zapisz testową wiadomość .eml", "lokalny-test.eml",
            TARGET_TYPES["email"].filter,
            options=options.DontUseNativeDialog | options.DontConfirmOverwrite,
        )
        if not selected:
            return

        path = Path(selected)
        if path.suffix.lower() != ".eml":
            path = path.with_name(path.name + ".eml")

        message = EmailMessage()
        message["From"] = "nadawca@example.invalid"
        message["To"] = "odbiorca@example.invalid"
        message["Date"] = "Thu, 01 Jan 2026 00:00:00 +0000"
        message["Subject"] = "Lokalny test AI Threat Lab"
        message.set_content(
            "To przykładowa wiadomość do lokalnego testu. Nie została wysłana."
        )
        try:
            with path.open("xb") as output:
                output.write(message.as_bytes())
        except FileExistsError:
            self.show_error(ValueError("Plik już istnieje. Wybierz inną nazwę."))
            return
        except OSError:
            self.show_error(ValueError("Nie można zapisać pliku .eml w wybranym miejscu."))
            return

        self.audit.target.setText(str(path))
        notice(self.audit.message, "Zapisano lokalny plik testowy. Wiadomość nie została wysłana.")

    def choose_report_dir(self) -> None:
        selected = self.directory_dialog("Wybierz katalog raportów", self.audit.output.text())
        if selected:
            self.audit.output.setText(selected)

    def choose_baseline(self) -> None:
        selected = self.directory_dialog("Wybierz audyt bazowy", self.audit.baseline.text())
        if selected:
            self.audit.baseline.setText(selected)

    def choose_osv_cache(self) -> None:
        options = QFileDialog.Option
        selected, _ = QFileDialog.getSaveFileName(
            self, "Wybierz plik pamięci OSV", self.audit.osv_cache.text(), "SQLite (*.sqlite *.db)",
            options=options.DontUseNativeDialog | options.DontConfirmOverwrite,
        )
        if selected:
            self.audit.osv_cache.setText(selected)

    def begin(
        self, activity: str, work: Callable, success: Callable, failure: Callable,
    ) -> None:
        if self.task is not None:
            return
        task = Task(self, work)
        task.on_success = success
        task.on_failure = failure
        task.scan_event.connect(self.on_scan_event, Qt.ConnectionType.QueuedConnection)
        task.finished.connect(self.finish, Qt.ConnectionType.QueuedConnection)
        self.task = task
        self.activity.setText(activity)
        self.activity.show()
        self.set_busy(True)
        task.start()

    def set_busy(self, busy: bool) -> None:
        for widget in (
            *self.navigation.buttons(), self.audit.preview, self.audit.start,
            self.audit.browse_target, self.audit.save_test_eml, self.audit.browse_output,
            self.audit.explanation_example,
            self.audit.target, self.audit.output, self.audit.profile, self.audit.limit,
            self.audit.mode, self.audit.dkim, self.audit.report_language,
            self.audit.recursive, self.audit.osv, self.audit.osv_pages, self.audit.osv_cache,
            self.audit.baseline, self.audit.browse_baseline, self.audit.browse_osv_cache,
            self.results.export, self.results.explain, self.results.limitations,
            self.results.explanation_settings, self.results.review_note,
            self.history.choose, self.history.refresh, self.history.table,
        ):
            widget.setEnabled(not busy)
        if busy:
            self.history.open.setEnabled(False)
            self.history.compare.setEnabled(False)
        else:
            self.history.update_actions()
            self.results.review_note.setEnabled(self.results.selected_finding() is not None)

    def finish(self) -> None:
        task = self.task
        self.task = None
        self.scan_control = None
        self.audit.progress.hide()
        self.audit.cancel.hide()
        self.audit.start.show()
        self.activity.hide()
        self.set_busy(False)
        task.deleteLater()
        if self.close_when_idle:
            self.close()
        elif task.error is not None:
            task.on_failure(task.error)
        else:
            task.on_success(task.result)

    def preview_audit(self) -> None:
        self.audit.clear_field_error()
        notice(self.audit.message, "")
        raw = self.audit.target.text()
        mode = self.audit.mode.currentData()
        parameters = self.audit.scan_parameters()

        def apply(plan):
            self.audit.show_plan(plan)
            notice(self.audit.message, "Plan gotowy. Możesz uruchomić audyt.")

        self.begin(
            "Przygotowywanie planu…", lambda _: prepare_plan(mode, raw, parameters),
            apply, self.audit_error,
        )

    def start_audit(self) -> None:
        if self.task is not None:
            return
        self.audit.clear_field_error()
        notice(self.audit.message, "")
        raw = self.audit.target.text()
        mode = self.audit.mode.currentData()
        output = clean_user_path(self.audit.output.text())
        baseline_input = clean_user_path(self.audit.baseline.text())
        parameters = self.audit.scan_parameters()

        def prepare(_):
            plan = prepare_plan(mode, raw, parameters)
            root = report_directory(output, plan)
            validate_cache_path(parameters["advisory_cache"])
            if not baseline_input:
                return plan, root, None
            baseline = Path(baseline_input).expanduser().absolute()
            if not baseline.is_dir():
                raise AuditFieldError("baseline", "Wybierz katalog istniejącego zapisu audytu.")
            if root.resolve().is_relative_to(baseline.resolve()):
                raise AuditFieldError("output", "Wybierz katalog raportów poza audytem bazowym.")
            return plan, root, baseline

        def continue_audit(prepared):
            plan, root, baseline = prepared
            self.run_prepared_audit(plan, root, parameters, baseline)

        self.begin(
            "Sprawdzanie zakresu…", prepare, continue_audit, self.audit_error,
        )

    def confirm_network(self, plan: dict) -> bool:
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Zgoda na połączenie")
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText("Ten audyt wymaga połączenia sieciowego.")
        dialog.setInformativeText(network_details(plan))
        allow = dialog.addButton("Zezwól raz", QMessageBox.ButtonRole.AcceptRole)
        cancel = dialog.addButton("Anuluj", QMessageBox.ButtonRole.RejectRole)
        dialog.setDefaultButton(cancel)
        dialog.exec()
        return dialog.clickedButton() is allow

    def run_prepared_audit(
        self, plan: dict, root: Path, parameters: dict, baseline: Path | None,
    ) -> None:
        self.audit.show_plan(plan)
        host = plan["approval_host"]
        network = bool(plan["network_destinations"])
        if network and not self.confirm_network(plan):
            notice(self.audit.message, "Anulowano audyt przed połączeniem.")
            return
        target = plan["target"]
        control = ScanControl()

        def work(publish):
            options = create_audit_options(
                target, network=network, allowed_hosts=(host,) if host else (), **parameters,
            )
            try:
                destination = get_unique_audit_directory(root, target, LANGUAGE)
                summary = run_audit(
                    options, destination, language=parameters["language"], baseline=baseline,
                    on_event=publish, control=control,
                )
            except OSError as error:
                raise AuditFieldError(
                    "output", str(error).strip() or "Sprawdź uprawnienia do katalogu raportów.",
                ) from error
            return root, destination, summary

        self.scan_control = control
        self.audit.cancel.setEnabled(True)
        self.audit.cancel.show()
        self.audit.start.hide()
        self.audit.progress.show()
        notice(self.audit.message, "Przygotowywanie audytu…")
        self.begin("Audyt w toku", work, self.audit_saved, self.audit_error)

    def audit_saved(self, value: tuple[Path, Path, dict]) -> None:
        root, destination, summary = value
        failed = [MODULES.get(key, key) for key in summary["failed_modules"]]
        if failed:
            notice(
                self.audit.message,
                f"Zapisano audyt z błędami. Moduły: {', '.join(failed)}.",
                "warning",
            )
        else:
            notice(self.audit.message, f"Zapisano audyt: {destination.name}")
        self.set_history_dir(root)
        self.load_results(destination, summary.get("report_language"))

    def audit_error(self, error: Exception) -> None:
        if isinstance(error, ScanCancelled):
            notice(self.audit.message, "Audyt został anulowany.")
            return
        details = str(error).strip() or "Brak szczegółów błędu. Spróbuj ponownie."
        if isinstance(error, AuditFieldError):
            inline = self.audit.show_field_error(error.field, details)
            notice(self.audit.message, "Audyt nie może ruszyć. Popraw zaznaczone pole.", "error")
            QTimer.singleShot(0, lambda: self.audit_view.ensureWidgetVisible(inline))
        else:
            notice(self.audit.message, f"Audyt nie powiódł się. {details}", "error")
            QTimer.singleShot(0, lambda: self.audit_view.ensureWidgetVisible(self.audit.message))

    def on_scan_event(self, event: ScanEvent) -> None:
        if self.scan_control is None:
            return
        if event.event == "scan_publishing":
            self.audit.cancel.setEnabled(False)
        text = EVENTS.get(event.event)
        if text:
            module = MODULES.get(event.module, event.module)
            if module:
                text = f"{text} · {module}"
            role = "warning" if event.event == "module_failed" else "info"
            notice(self.audit.message, text, role)

    def cancel_audit(self) -> None:
        if self.scan_control is None:
            return
        accepted = self.scan_control.request_cancel()
        self.audit.cancel.setEnabled(False)
        message = "Anulowanie audytu…" if accepted else "Trwa kończenie zapisu audytu…"
        notice(self.audit.message, message)

    def set_history_dir(self, folder: Path) -> None:
        self.history.root = folder
        self.history.path.setText(str(folder))
        self.history_loaded = False
        self.history.show_runs({"runs": [], "invalid_runs": 0})

    def choose_history_dir(self) -> None:
        selected = self.directory_dialog("Wybierz katalog historii", str(self.history.root))
        if selected:
            self.set_history_dir(Path(selected))
            self.load_history()

    def load_history(self) -> None:
        root = self.history.root

        def apply(catalog):
            self.history.show_runs(catalog)
            self.history_loaded = True

        def failure(error):
            self.history.show_runs({"runs": [], "invalid_runs": 0})
            notice(self.history.message, str(error), "error")

        notice(self.history.message, "Odczytywanie zapisanych audytów…")
        self.begin(
            "Odczytywanie historii…",
            lambda _: get_audit_history(root) if root.exists() else {"runs": [], "invalid_runs": 0},
            apply, failure,
        )

    def open_history_run(self) -> None:
        rows = self.history.selected_rows()
        if len(rows) == 1 and rows[0]["verification"] == "verified":
            self.load_results(self.history.root / rows[0]["directory"])

    def load_results(self, destination: Path, language: str | None = None) -> None:
        language = language or self.audit.report_language.currentData()
        def apply(results):
            self.loaded_results = results
            self.results.show_results(destination, results)
            self.select_page(1)

        def failure(error):
            details = str(error).strip() or "Brak szczegółów błędu odczytu."
            text = f"Nie udało się otworzyć zapisanego audytu. {details}"
            if self.views.currentWidget() is self.audit_view:
                notice(self.audit.message, text, "error")
                self.audit_view.ensureWidgetVisible(self.audit.message)
            else:
                self.message_dialog("Błąd odczytu wyników", text, "error")

        self.begin(
            "Odczytywanie wyników…",
            lambda _: get_audit_results(destination, language=language),
            apply, failure,
        )

    def compare_history_runs(self) -> None:
        rows = self.history.selected_rows()
        if len(rows) != 2 or not self.history.compare.isEnabled():
            return
        old, new = sorted(rows, key=lambda row: (row["created_at"], row["directory"]))
        previous, current = [self.history.root / row["directory"] for row in (old, new)]
        self.begin(
            "Porównywanie audytów…",
            lambda _: compare_bundles(read_bundle(previous), read_bundle(current)),
            lambda result: self.show_comparison(previous, current, result),
            self.show_error,
        )

    def show_comparison(self, previous: Path, current: Path, result: dict) -> None:
        subtitle = f"Starszy audyt: {previous.name}\nNowszy audyt: {current.name}"
        if not result["comparable"]:
            reasons = {
                "scope_or_options_changed": "Zmieniono zakres lub opcje audytu.",
                "module_failure": "Co najmniej jeden przebieg zawiera błąd modułu.",
                "module_coverage_changed": "Zmienił się zakres działania modułów.",
            }
            self.message_dialog("Nie można porównać audytów", reasons[result["reason"]], "warning")
            return
        sections = []
        for key, title in (
            ("new_observations", "Nowe"),
            ("still_observed", "Nadal wykrywane"),
            ("no_longer_observed", "Niewykryte ponownie"),
        ):
            findings = result[key]
            details = [describe_finding(item, language=LANGUAGE) for item in findings]
            lines = [
                f"• {item.title} · {item.file_path or item.target}"
                + (f":{item.line_range}" if item.line_range else "")
                for item in details
            ]
            sections.append("\n".join([f"{title} ({len(findings)})", *lines]))
        sections.append(
            "Brak ponownego wykrycia nie potwierdza poprawki. "
            "Na wynik wpływają m.in. limity i zmiany w analizowanych plikach.",
        )
        self.text_dialog("Porównanie audytów", subtitle, "\n\n".join(sections))

    def show_limitations(self) -> None:
        if self.loaded_results is None:
            return
        results = self.loaded_results
        sections = [results["notice"]]
        if results["failed_components"]:
            failed = [MODULES.get(key, key) for key in results["failed_components"]]
            sections.append("Błędy modułów\n" + "\n".join(failed))
        sections.append("Uwagi o zakresie\n" + "\n".join(
            f'• {item["notice"]}' for item in results["not_checked"]
        ))
        self.text_dialog("Zakres i ograniczenia", self.results.target.text(), "\n\n".join(sections))

    def show_explanation_example(self) -> None:
        self.text_dialog(
            "Symulacja lokalna",
            "Przykład wyjaśnienia na fikcyjnych danych",
            "Ustalenie przykładowe: strona ładuje zewnętrzny skrypt bez deklarowanej "
            "kontroli integralności.\n\n"
            "Do sprawdzenia: potwierdź źródło skryptu i sposób weryfikacji jego integralności.\n\n"
            "To gotowy przykład wyświetlany offline. Nie powstaje raport ani żądanie do dostawcy.",
        )

    def explain_report(self) -> None:
        run_dir = self.results.run_dir
        if run_dir is not None:
            self.prepare_report_explanation(run_dir)

    def prepare_report_explanation(self, run_dir: Path, provider: str | None = None) -> None:
        self.begin(
            "Przygotowywanie podglądu wyjaśnienia…",
            lambda _: prepare_explanation(run_dir, provider),
            self.request_explanation,
            self.show_explanation_error if provider else (
                lambda error: self.choose_explanation(run_dir, error)
            ),
        )

    def choose_explanation(self, run_dir: Path, error: Exception) -> None:
        if isinstance(error, ExplanationConfigMissing):
            provider = configure_explanation(self)
        elif isinstance(error, ExplanationProviderRequired):
            provider = choose_explanation_provider(self, error.providers)
        else:
            self.show_explanation_error(error)
            return
        if provider:
            self.prepare_report_explanation(run_dir, provider)

    def request_explanation(self, prepared: PreparedExplanation) -> None:
        key = confirm_explanation(self, prepared)
        if key is not None:
            self.begin(
                "Oczekiwanie na wyjaśnienie…",
                lambda _: prepared.send(key),
                lambda text: self.text_dialog("Wyjaśnienie raportu", "Porada do weryfikacji", text),
                self.show_explanation_error,
            )

    def show_explanation_error(self, error: Exception) -> None:
        if isinstance(error, ExplanationFailure):
            facts = error.diagnostics
        else:
            facts = ExplanationDiagnostics(stage="", request="unknown", reservation=None)
        show_explanation_failure(self, facts)

    def open_review_note(self) -> None:
        run = self.results.run_dir
        finding = self.results.selected_finding()
        if run is None or finding is None or self.loaded_results is None:
            return
        if self.loaded_results["origin"] not in ("verified_scan", "verified_batch"):
            self.message_dialog(
                "Notatka niedostępna", "Otwórz zweryfikowany zapis audytu.", "error",
            )
            return
        expected = canonical_digest(self.loaded_results["report"])
        identifier = finding["id"]
        expected_manifest = self.loaded_results.get("manifest")

        def verify(_):
            binding = review_binding(run, identifier, expected_manifest=expected_manifest)
            if binding["report_sha256"] != expected:
                raise ValidationError("Raport się zmienił; otwórz go ponownie.")
            return binding

        self.begin(
            "Sprawdzanie zapisanego ustalenia…", verify,
            lambda binding: ReviewNoteDialog(self, run, identifier, binding).exec(),
            self.show_error,
        )

    def export_report(self) -> None:
        run_dir = self.results.run_dir
        if run_dir is None:
            return
        documents = QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.DocumentsLocation,
        )
        folder = Path(documents)
        if not folder.is_absolute() or folder == folder.parent or not folder.is_dir():
            folder = Path.home()
        safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", run_dir.name)[:150].strip(" .")
        suggestion = folder / f"Raport_{safe_name or 'audyt'}.pdf"
        selected, selected_filter = QFileDialog.getSaveFileName(
            self, "Eksportuj raport", str(suggestion), ";;".join(FORMATS),
            options=(
                QFileDialog.Option.DontUseNativeDialog | QFileDialog.Option.DontConfirmOverwrite
            ),
        )
        if not selected:
            return
        output = Path(selected)
        fmt = FORMATS[selected_filter]
        if output.suffix.lower().removeprefix(".") in FORMATS.values():
            output = output.with_suffix(f".{fmt}")
        else:
            output = output.with_name(f"{output.name}.{fmt}")
        self.begin(
            "Eksportowanie raportu…",
            lambda _: export_audit_report(
                run_dir, output, format=fmt, overwrite_exports=False,
                language=self.loaded_results["language"] if self.loaded_results else LANGUAGE,
            ),
            lambda _: self.message_dialog("Raport zapisany", str(output)),
            self.show_export_error,
        )

    def show_export_error(self, error: Exception) -> None:
        if isinstance(error, PermissionError):
            self.message_dialog(
                "Brak uprawnień do zapisu",
                "Kliknij ponownie „Eksportuj raport…” i wybierz folder, w którym możesz "
                "zapisywać pliki, na przykład Dokumenty. Wynik audytu pozostaje otwarty.",
                "error",
            )
        elif isinstance(error, FileExistsError):
            self.message_dialog(
                "Plik już istnieje",
                "Kliknij ponownie „Eksportuj raport…” i wybierz nową nazwę pliku.",
                "error",
            )
        else:
            self.show_error(error)

    def message_dialog(self, title: str, text: str, role: str = "info") -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)
        layout.addWidget(label(title, "heading"))
        body = label(wrap=True)
        notice(body, text, role)
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(body)
        close = button("Zamknij")
        close.setDefault(True)
        close.clicked.connect(dialog.accept)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)
        dialog.setMinimumWidth(390)
        dialog.resize(490, dialog.sizeHint().height())
        dialog.exec()

    def text_dialog(self, title: str, subtitle: str, text: str) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        layout.addWidget(label(title, "heading"))
        layout.addWidget(label(subtitle, "muted", wrap=True))
        body = QPlainTextEdit(text)
        body.setReadOnly(True)
        layout.addWidget(body, 1)
        close = button("Zamknij")
        close.clicked.connect(dialog.accept)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)
        dialog.resize(660, 460)
        dialog.exec()

    def show_error(self, error: Exception) -> None:
        self.message_dialog("Operacja nie powiodła się", str(error), "error")

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.tools.running:
            event.ignore()
            self.message_dialog("Narzędzie w toku", "Zakończ operację w zakładce Narzędzia.")
            return
        if self.task is None:
            event.accept()
            return
        event.ignore()
        if self.scan_control is not None:
            choice = QMessageBox.question(
                self, "Audyt w toku", "Anulować audyt i zamknąć okno?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if choice == QMessageBox.StandardButton.Yes:
                self.close_when_idle = True
                if self.task is None:
                    QTimer.singleShot(0, self.close)
                else:
                    self.cancel_audit()
        else:
            self.message_dialog("Operacja w toku", "Poczekaj na jej zakończenie.")


def run() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("AI Threat Lab")
    apply_theme(app)
    window = MainWindow()
    window.show()
    return app.exec()
