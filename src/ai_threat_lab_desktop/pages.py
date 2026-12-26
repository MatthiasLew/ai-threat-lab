"""Views for the audit form, saved results, and history."""

from html import escape
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ai_threat_lab.gui_api import get_scan_profiles
from ai_threat_lab.path_utils import clean_user_path

from .targets import TARGET_TYPES, network_details
from .widgets import ACCENT, ERROR, WARN, ComboBox, button, icon, label, notice, panel, rule

LANGUAGE = "pl"
PROFILE_TARGETS = {"project", "github", "other"}
PRIORITIES = {"P1": ERROR, "P2": WARN, "P3": ACCENT}
CONFIRMATION = {"candidate": "Do weryfikacji", "unverified": "Niezweryfikowane"}
MODULES = {
    "target_assessment": "Analiza celu",
    "dependency_inventory": "Inwentaryzacja zależności",
    "osv_advisories": "Sprawdzenie wersji zależności w OSV",
    "dependency_advisories": "Sprawdzenie komunikatów o zależnościach",
}
TARGET_FAILURE_HINTS = {
    "github_repository": "Sprawdź adres repozytorium i dostęp do GitHub API.",
    "website": "Brak podstaw do oceny strony. Sprawdź adres HTTPS i dostępność odpowiedzi.",
    "mail_message": "Sprawdź, czy plik .eml jest poprawnym, zwykłym plikiem do 1 MiB.",
    "mail_domain": "Sprawdź domenę i dostęp do usługi DNS-over-HTTPS.",
    "mailbox_account": "Sprawdź konto i ważność tokena OAuth2 w GMAIL_ACCESS_TOKEN.",
}
# Verified reports currently record unavailable HTTP body checks as notices.
HTTP_BODY_LIMITS = {
    "Non-200 response body unchecked.": "Odpowiedź miała kod inny niż HTTP 200.",
    "HTML body exceeded the size limit; body unchecked.": "Treść przekroczyła limit rozmiaru.",
    "HTML body read incomplete or failed; body unchecked.": "Niepełny lub nieudany odczyt treści.",
    "Response is not unambiguously declared text/html; body unchecked.":
        "Odpowiedź nie deklarowała jednoznacznie typu text/html.",
    "HTML body encoding/charset unsupported; body unchecked.":
        "Kodowanie treści nie jest obsługiwane.",
    "HTML body size/encoding unsupported; body unchecked.":
        "Rozmiar lub kodowanie treści nie jest obsługiwane.",
}
TOOLS = {
    "local_inventory": "Kod, konfiguracja i wzorce sekretów",
    "python_review": "Analiza statyczna kodu Python",
    "binary_archive_review": "Struktura pliku PE, ELF lub ZIP",
    "saved_mail_review": "Nagłówki, linki i formularze wiadomości",
    "mail_attachment_structures": "Metadane i struktura załączników",
    "saved_html_review": "Formularze i zasoby zapisanego HTML",
    "authentication_patterns": "Zdarzenia uwierzytelniania",
    "openssh_journal_review": "Zapisane zdarzenia OpenSSH",
    "dependency_inventory": "Inwentaryzacja zależności",
    "github_snapshot": "Pobranie kodu i manifestów z jednego commita",
    "passive_https": "Nagłówki bezpieczeństwa i zawartość odpowiedzi HTTPS",
    "mail_dns": "Rekordy SPF, DMARC i wybrany DKIM",
    "gmail_settings": "Reguły przekazywania i filtry Gmail",
    "verified_report_bundle": "Zapis paczki wyników",
}


def page_layout(widget: QWidget) -> QVBoxLayout:
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(34, 26, 34, 26)
    layout.setSpacing(16)
    return layout


def page_heading(title: str, subtitle: str) -> QVBoxLayout:
    heading = QVBoxLayout()
    heading.setSpacing(4)
    heading.addWidget(label(title, "title"))
    heading.addWidget(label(subtitle, "muted", wrap=True))
    return heading


def scroll_area(widget: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(widget)
    return scroll


def field(title: str, widget: QWidget) -> QLabel:
    heading = label(title, "field")
    heading.setBuddy(widget)
    widget.setAccessibleName(title.replace("&", ""))
    return heading


def table(headers: tuple[str, ...], stretch: int) -> QTableWidget:
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.verticalHeader().hide()
    widget.verticalHeader().setDefaultSectionSize(38)
    widget.setShowGrid(False)
    widget.setAlternatingRowColors(True)
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    widget.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return widget


def populate_table(widget: QTableWidget, rows: list[tuple]) -> None:
    widget.setUpdatesEnabled(False)
    try:
        widget.clearSelection()
        widget.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(f"<qt>{escape(str(value))}</qt>")
                widget.setItem(row, column, item)
    finally:
        widget.setUpdatesEnabled(True)


class AuditPage(QWidget):
    def __init__(self, reports_dir: Path) -> None:
        super().__init__()
        layout = page_layout(self)
        layout.addLayout(page_heading(
            "Nowy audyt", "Wybierz cel i sprawdź zakres dostępnych kontroli bezpieczeństwa.",
        ))
        self.message = label(wrap=True)
        self.message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.message.hide()
        layout.addWidget(self.message)
        self.invalid_field: str | None = None
        self.field_messages: dict[str, QLabel] = {}

        columns = QHBoxLayout()
        columns.setSpacing(16)
        form, content = panel(22)
        form.setMinimumWidth(440)
        content.addWidget(label("Konfiguracja audytu", "heading"))
        content.addSpacing(2)
        self.mode = ComboBox()
        for key, target_type in TARGET_TYPES.items():
            self.mode.addItem(target_type.title, key)
        content.addWidget(field("Rodzaj celu", self.mode))
        content.addWidget(self.mode)

        self.target = QLineEdit()
        self.target.setPlaceholderText("Wklej ścieżkę do folderu")
        self.browse_target = button("Wybierz…", glyph="folder")
        content.addWidget(field("Adres lub ścieżka celu", self.target))
        path_row = QHBoxLayout()
        path_row.addWidget(self.target, 1)
        path_row.addWidget(self.browse_target)
        content.addLayout(path_row)
        self.add_field_message("target", content)
        self.target_hint = label(role="caption", wrap=True)
        content.addWidget(self.target_hint)
        self.save_test_eml = button("Zapisz testową wiadomość .eml")
        content.addWidget(self.save_test_eml, alignment=Qt.AlignmentFlag.AlignLeft)
        self.explanation_example = button("Przykład wyjaśnienia offline")
        content.addWidget(self.explanation_example, alignment=Qt.AlignmentFlag.AlignLeft)
        self.dkim = QLineEdit()
        self.dkim.setPlaceholderText("np. google")
        self.dkim_label = field("Selektor DKIM (opcjonalny)", self.dkim)
        content.addWidget(self.dkim_label)
        content.addWidget(self.dkim)
        self.add_field_message("dkim", content)

        self.profile = ComboBox()
        self.profiles = get_scan_profiles()
        for key, profile in self.profiles.items():
            self.profile.addItem(profile["name_pl"], key)
        self.profile.setCurrentIndex(self.profile.findData("standard"))
        self.profile_label = field("Profil skanowania", self.profile)
        content.addWidget(self.profile_label)
        self.limit = QSpinBox()
        self.limit.setAccessibleName("Limit plików")
        self.limit.setRange(1, 10_000)
        self.limit.setValue(1000)
        self.limit.hide()
        profile_row = QHBoxLayout()
        profile_row.addWidget(self.profile, 1)
        profile_row.addWidget(self.limit)
        content.addLayout(profile_row)

        self.output = QLineEdit(str(reports_dir))
        self.browse_output = button("Zmień…")
        content.addWidget(field("Katalog raportów", self.output))
        output_row = QHBoxLayout()
        output_row.addWidget(self.output, 1)
        output_row.addWidget(self.browse_output)
        content.addLayout(output_row)
        self.add_field_message("output", content)

        self.advanced = button("Opcje zaawansowane")
        self.advanced.setCheckable(True)
        content.addWidget(self.advanced, alignment=Qt.AlignmentFlag.AlignLeft)
        advanced, settings = panel(14)
        self.advanced.toggled.connect(advanced.setVisible)
        advanced.hide()
        content.addWidget(advanced)
        self.report_language = ComboBox()
        self.report_language.addItem("Polski", "pl")
        self.report_language.addItem("English", "en")
        settings.addWidget(field("Język wyników i raportu", self.report_language))
        settings.addWidget(self.report_language)

        self.baseline = QLineEdit()
        self.baseline.setPlaceholderText("Opcjonalny katalog zapisanego audytu")
        self.browse_baseline = button("Wybierz…", glyph="folder")
        baseline_row = QHBoxLayout()
        baseline_row.addWidget(self.baseline, 1)
        baseline_row.addWidget(self.browse_baseline)
        settings.addWidget(field("Audyt bazowy do porównania", self.baseline))
        settings.addLayout(baseline_row)
        self.add_field_message("baseline", settings)

        self.dependency_options = QWidget()
        dependencies = QVBoxLayout(self.dependency_options)
        dependencies.setContentsMargins(0, 0, 0, 0)
        self.recursive = QCheckBox("Uwzględnij zależności w podkatalogach")
        self.osv = QCheckBox("Sprawdź wersje zależności w bazie OSV")
        dependencies.addWidget(self.recursive)
        dependencies.addWidget(self.osv)
        self.osv_options = QWidget()
        osv = QVBoxLayout(self.osv_options)
        osv.setContentsMargins(0, 0, 0, 0)
        self.osv_pages = QSpinBox()
        self.osv_pages.setRange(1, 20)
        self.osv_pages.setValue(10)
        self.osv_cache = QLineEdit()
        self.osv_cache.setPlaceholderText("Opcjonalna ścieżka do pliku SQLite")
        self.browse_osv_cache = button("Wybierz…", glyph="report")
        osv.addWidget(field("Limit stron OSV", self.osv_pages))
        osv.addWidget(self.osv_pages)
        osv.addWidget(field("Pamięć podręczna OSV", self.osv_cache))
        cache_row = QHBoxLayout()
        cache_row.addWidget(self.osv_cache, 1)
        cache_row.addWidget(self.browse_osv_cache)
        osv.addLayout(cache_row)
        self.add_field_message("osv_cache", osv)
        dependencies.addWidget(self.osv_options)
        self.osv_options.hide()
        self.osv.toggled.connect(self.osv_options.setVisible)
        settings.addWidget(self.dependency_options)

        self.progress = QProgressBar()
        self.progress.setAccessibleName("Postęp audytu")
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.hide()
        content.addWidget(self.progress)
        content.addWidget(rule())
        actions = QHBoxLayout()
        self.preview = button("Podgląd planu")
        self.start = button("Uruchom audyt", "primary", "play")
        self.cancel = button("Anuluj audyt")
        self.cancel.hide()
        actions.addWidget(self.preview)
        actions.addStretch()
        actions.addWidget(self.cancel)
        actions.addWidget(self.start)
        content.addLayout(actions)
        columns.addWidget(form, 5)

        scope, summary = panel(22)
        scope.setMinimumWidth(255)
        glyph = QLabel()
        glyph.setPixmap(icon("scan").pixmap(20, 20))
        scope_heading = QHBoxLayout()
        scope_heading.addWidget(glyph)
        scope_heading.addWidget(label("Zakres analizy", "heading"))
        scope_heading.addStretch()
        summary.addLayout(scope_heading)
        self.scope_text = label(role="muted", wrap=True)
        summary.addWidget(self.scope_text)
        self.disclosure = label(wrap=True)
        self.disclosure.hide()
        summary.addWidget(self.disclosure)
        summary.addWidget(rule())
        self.scope_profile = label(role="strong", wrap=True)
        summary.addWidget(self.scope_profile)
        self.limit_help = label(
            "Limit określa maksymalną liczbę plików w analizie projektu.", "caption", wrap=True,
        )
        summary.addWidget(self.limit_help)
        summary.addStretch()
        summary.addWidget(rule())
        summary.addWidget(label(
            "Raport pokaże uwagi o zakresie i ewentualne błędy modułów.",
            "caption", wrap=True,
        ))
        columns.addWidget(scope, 3)
        layout.addLayout(columns)
        layout.addStretch()
        self.update_target_type()
        self.reset_plan()

    def add_field_message(self, name: str, layout: QVBoxLayout) -> None:
        message = label(wrap=True)
        message.hide()
        self.field_messages[name] = message
        layout.addWidget(message)

    def mark_field(self, name: str, message: str) -> None:
        widget = getattr(self, name)
        widget.setProperty("invalid", bool(message))
        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()
        notice(self.field_messages[name], message, "field-error")

    def show_field_error(self, name: str, message: str) -> QLabel:
        self.clear_field_error()
        if name in {"baseline", "osv_cache"}:
            self.advanced.setChecked(True)
        self.invalid_field = name
        self.mark_field(name, message)
        getattr(self, name).setFocus()
        return self.field_messages[name]

    def clear_field_error(self, name: str | None = None) -> None:
        if self.invalid_field and (name is None or name == self.invalid_field):
            self.mark_field(self.invalid_field, "")
            self.invalid_field = None
            notice(self.message, "")

    def update_target_type(self) -> None:
        mode = self.mode.currentData()
        target_type = TARGET_TYPES[mode]
        self.target.setPlaceholderText(target_type.placeholder)
        self.browse_target.setVisible(bool(target_type.picker))
        self.save_test_eml.setVisible(mode == "email")
        self.target_hint.setText(target_type.hint)
        self.target_hint.setVisible(bool(target_type.hint))
        mail_domain = mode == "domain"
        self.dkim_label.setVisible(mail_domain)
        self.dkim.setVisible(mail_domain)
        for widget in (self.profile, self.profile_label, self.scope_profile, self.limit_help):
            widget.setVisible(mode in PROFILE_TARGETS)
        self.dependency_options.setVisible(mode in PROFILE_TARGETS)

    def scan_parameters(self) -> dict:
        mode = self.mode.currentData()
        profiles = mode in PROFILE_TARGETS
        share = profiles and self.osv.isChecked()
        return {
            "profile": self.profile.currentData() if profiles else None,
            "max_files": self.limit.value() if profiles else 50,
            "language": self.report_language.currentData(),
            "dkim_selector": (self.dkim.text().strip() or None) if mode == "domain" else None,
            "recursive_dependencies": profiles and self.recursive.isChecked(),
            "share_packages": share,
            "max_pages": self.osv_pages.value() if share else 10,
            "advisory_cache": (clean_user_path(self.osv_cache.text()) or None) if share else None,
        }

    def reset_plan(self) -> None:
        config = self.profiles[self.profile.currentData()]
        self.limit.setVisible(
            self.mode.currentData() in PROFILE_TARGETS and config["id"] == "custom",
        )
        count = config["max_files"] or self.limit.value()
        self.scope_profile.setText(
            f'{config["name_pl"]} · do {count:,} plików'.replace(",", " "),
        )
        self.scope_text.setText("Wybierz cel i otwórz podgląd planu, aby poznać zakres kontroli.")
        notice(self.disclosure, "")

    def show_plan(self, plan: dict) -> None:
        tools = [TOOLS.get(tool["id"], tool["purpose"]) for tool in plan["tools"]]
        self.scope_text.setText("\n\n".join(f"•  {tool}" for tool in tools))
        notice(self.disclosure, network_details(plan), "warning")


class ResultsPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.run_dir: Path | None = None
        self.findings: list[dict] = []
        self.visible_findings: list[dict] = []
        self.failed_components: list[str] = []
        self.target_kind = ""
        self.http_body_limits = []
        layout = page_layout(self)
        layout.addLayout(page_heading("Wyniki", "Ustalenia, dowody i zalecenia z audytu."))
        self.views = QStackedWidget()
        layout.addWidget(self.views, 1)
        empty, empty_layout = panel(24)
        empty_layout.addWidget(label("Brak otwartego audytu", "heading"))
        empty_layout.addWidget(label(
            "Uruchom analizę lub otwórz zapisany przebieg z historii.",
            "muted", wrap=True,
        ))
        empty_layout.addStretch()
        self.views.addWidget(empty)

        body = QWidget()
        content = QVBoxLayout(body)
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(12)
        top = QHBoxLayout()
        self.target = label(role="strong", wrap=True)
        self.export = button("Eksportuj raport…", "primary", "download")
        top.addWidget(self.target, 1)
        self.explain = button("Wyjaśnij raport…")
        top.addWidget(self.explain)
        self.explanation_settings = button("Ustawienia wyjaśnień")
        top.addWidget(self.explanation_settings)
        top.addWidget(self.export)
        content.addLayout(top)
        metrics = QHBoxLayout()
        self.metrics = []
        for title in ("Ustalenia", "Priorytety P1 i P2", "Uwagi o zakresie"):
            card, card_layout = panel(12)
            metric = label(role="metric")
            self.metrics.append(metric)
            card_layout.setSpacing(2)
            card_layout.addWidget(label(title, "caption"))
            card_layout.addWidget(metric)
            metrics.addWidget(card, 1)
        content.addLayout(metrics)
        warnings = QHBoxLayout()
        self.status = label(wrap=True)
        self.limitations = button("Zobacz zakres i ograniczenia")
        warnings.addWidget(self.status, 1)
        warnings.addWidget(self.limitations)
        content.addLayout(warnings)

        filters = QHBoxLayout()
        self.query = QLineEdit()
        self.query.setAccessibleName("Szukaj w ustaleniach")
        self.query.setPlaceholderText("Szukaj po nazwie, regule lub pliku")
        self.priority = ComboBox()
        self.priority.setAccessibleName("Filtr priorytetów")
        self.priority.addItems(["Wszystkie priorytety", "P1", "P2", "P3", "P4"])
        filters.addWidget(self.query, 1)
        filters.addWidget(self.priority)
        content.addLayout(filters)

        split = QSplitter()
        self.table = table(("Priorytet", "Ustalenie", "Reguła"), stretch=1)
        self.table.setAccessibleName("Lista ustaleń")
        self.table.setColumnWidth(0, 72)
        self.table.setColumnWidth(2, 94)
        self.table.setMinimumWidth(295)
        details, details_layout = panel(16)
        self.detail_title = label(role="heading", wrap=True)
        self.detail_meta = label(role="muted", wrap=True)
        self.detail_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.details = QPlainTextEdit()
        self.details.setAccessibleName("Szczegóły ustalenia")
        self.details.setReadOnly(True)
        details_layout.addWidget(self.detail_title)
        details_layout.addWidget(self.detail_meta)
        details_layout.addWidget(self.details, 1)
        self.review_note = button("Notatka recenzenta…")
        details_layout.addWidget(self.review_note)
        self.review_note.setEnabled(False)
        split.addWidget(self.table)
        split.addWidget(details)
        split.setChildrenCollapsible(False)
        split.setSizes([515, 425])
        content.addWidget(split, 1)
        self.views.addWidget(body)
        self.query.textChanged.connect(self.filter)
        self.priority.currentIndexChanged.connect(self.filter)
        self.table.itemSelectionChanged.connect(self.update_detail)

    def show_results(self, run_dir: Path, results: dict) -> None:
        self.run_dir = run_dir
        self.findings = results["detailed_findings"]
        self.failed_components = results["failed_components"]
        self.target_kind = results["scope"].get("target_kind", "")
        self.http_body_limits = []
        if self.target_kind == "website":
            self.http_body_limits = list(dict.fromkeys(
                HTTP_BODY_LIMITS[item["notice"]] for item in results["not_checked"]
                if item["notice"] in HTTP_BODY_LIMITS
            ))
        self.target.setText(results["scope"].get("target") or run_dir.name)
        summary = results["summary"]
        counts = summary["triage_counts"]
        for metric, value in zip(self.metrics, (
            summary["unique_findings"], counts.get("P1", 0) + counts.get("P2", 0),
            len(results["not_checked"]),
        ), strict=True):
            metric.setText(str(value))
        failed = [MODULES.get(key, key) for key in self.failed_components]
        if failed:
            notice(self.status, f"Audyt z błędami · {', '.join(failed)}", "warning")
        elif self.http_body_limits:
            notice(self.status, "Nie zbadano treści odpowiedzi HTTP", "warning")
        else:
            notice(self.status, "Analiza częściowa · ograniczony zakres kontroli", "info")
        self.views.setCurrentIndex(1)
        self.query.clear()
        self.priority.setCurrentIndex(0)
        self.filter()

    def filter(self) -> None:
        query = self.query.text().strip().casefold()
        priority = self.priority.currentText() if self.priority.currentIndex() else ""
        self.visible_findings = [
            item for item in self.findings
            if (not priority or item["triage_priority"] == priority)
            and query in " ".join(
                item[key] or "" for key in ("title", "rule_code", "file_path")
            ).casefold()
        ]
        populate_table(self.table, [
            (item["triage_priority"], item["title"], item["rule_code"])
            for item in self.visible_findings
        ])
        for index, item in enumerate(self.visible_findings):
            color = PRIORITIES.get(item["triage_priority"])
            if color:
                self.table.item(index, 0).setForeground(QColor(color))
        if self.visible_findings:
            self.table.selectRow(0)
        self.update_detail()

    def selected_finding(self) -> dict | None:
        rows = self.table.selectionModel().selectedRows()
        if rows and rows[0].row() < len(self.visible_findings):
            return self.visible_findings[rows[0].row()]
        return None

    def update_detail(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        self.review_note.setEnabled(self.selected_finding() is not None)
        if not rows or rows[0].row() >= len(self.visible_findings):
            if self.findings:
                title = "Brak wyników filtra"
                details = "Zmień szukaną frazę lub wybierz inny priorytet."
            elif self.failed_components:
                title = "Audyt zakończył się z błędami"
                details = (
                    "Przebieg nie dostarczył ustaleń. Otwórz zakres i ograniczenia, "
                    "żeby zobaczyć błędy modułów i uwagi o zakresie."
                )
                if "target_assessment" in self.failed_components:
                    hint = TARGET_FAILURE_HINTS.get(self.target_kind)
                    if hint:
                        details += f"\n\n{hint}"
            elif self.http_body_limits:
                title = "Brak ustaleń · treść HTTP niezbadana"
                details = " ".join(self.http_body_limits)
                details += "\n\nBrak ustaleń dotyczy tylko wykonanych kontroli."
            elif self.target_kind == "website":
                title = "Brak ustaleń w sprawdzonej odpowiedzi HTTPS"
                details = (
                    "Wykonane kontrole jednej odpowiedzi nie zwróciły ustaleń. "
                    "To nie jest ocena całej strony."
                )
            elif self.target_kind == "mail_message":
                title = "Brak ustaleń w lokalnym pliku .eml"
                details = (
                    "Wykonane kontrole zapisanej wiadomości nie potwierdzają nadawcy "
                    "ani dostępu do skrzynki. Zobacz zakres i ograniczenia."
                )
            else:
                title = "Brak ustaleń w zbadanym zakresie"
                details = "Wybierz „Zobacz zakres i ograniczenia”, aby sprawdzić pokrycie audytu."
            self.detail_title.setText(title)
            self.detail_meta.clear()
            self.details.setPlainText(details)
            return
        item = self.visible_findings[rows[0].row()]
        location = item["file_path"] or item["target"]
        if item["line_range"]:
            location = f'{location}:{item["line_range"]}'
        status = CONFIRMATION.get(item["confirmation_status"], item["confirmation_status"])
        self.detail_title.setText(item["title"])
        self.detail_meta.setText(f'{item["triage_priority"]} · {status}\n{location}')
        sections = (
            ("Co wykryto", "what_was_detected"), ("Dowód", "evidence"),
            ("Dlaczego to ważne", "mechanism"), ("Możliwe skutki", "consequences"),
            ("Zalecenie", "recommendation"), ("Przykład poprawki", "code_example"),
            ("Weryfikacja poprawki", "verification_steps"),
            ("Ograniczenia", "analysis_limitations"),
        )
        self.details.setPlainText("\n\n".join(
            f"{heading}\n{item[key]}" for heading, key in sections if item.get(key)
        ))


class HistoryPage(QWidget):
    def __init__(self, reports_dir: Path) -> None:
        super().__init__()
        self.root = reports_dir
        self.rows: list[dict] = []
        layout = page_layout(self)
        layout.addLayout(page_heading("Historia", "Otwieraj i porównuj zapisane przebiegi audytu."))
        heading = QHBoxLayout()
        self.path = label(str(self.root), "muted", wrap=True)
        self.choose = button("Wybierz katalog…", glyph="folder")
        self.refresh = button("Odśwież")
        heading.addWidget(self.path, 1)
        heading.addWidget(self.choose)
        heading.addWidget(self.refresh)
        layout.addLayout(heading)
        self.message = label(wrap=True)
        layout.addWidget(self.message)
        self.table = table(("Cel lub katalog", "Data zapisu", "Ustalenia", "Integralność"), 0)
        self.table.setAccessibleName("Zapisane przebiegi audytu")
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        for col, width in enumerate((154, 90, 132), start=1):
            self.table.setColumnWidth(col, width)
        layout.addWidget(self.table, 1)
        actions = QHBoxLayout()
        actions.addWidget(label("Ctrl + klik, aby zaznaczyć dwa audyty.", "caption"))
        actions.addStretch()
        self.compare = button("Porównaj")
        self.open = button("Otwórz wyniki", "primary", "report")
        actions.addWidget(self.compare)
        actions.addWidget(self.open)
        layout.addLayout(actions)
        self.table.itemSelectionChanged.connect(self.update_actions)
        self.update_actions()

    def selected_rows(self) -> list[dict]:
        return [self.rows[index.row()] for index in self.table.selectionModel().selectedRows()
                if index.row() < len(self.rows)]

    def update_actions(self) -> None:
        rows = self.selected_rows()
        verified = all(row["verification"] == "verified" for row in rows)
        self.open.setEnabled(len(rows) == 1 and verified)
        self.compare.setEnabled(
            len(rows) == 2 and verified and all(row["kind"] == "scan" for row in rows),
        )

    def show_runs(self, catalog: dict) -> None:
        self.rows = sorted(
            catalog["runs"], key=lambda row: row.get("created_at") or "", reverse=True,
        )
        populate_table(self.table, [
            (
                " · ".join(row.get("targets", [])) or row["directory"],
                (row.get("created_at") or "")[:16].replace("T", " ") or "—",
                row.get("unique_findings", "—"),
                "Zweryfikowana" if row["verification"] == "verified" else "Błąd odczytu",
            )
            for row in self.rows
        ])
        for index, row in enumerate(self.rows):
            if row["verification"] != "verified":
                self.table.item(index, 3).setForeground(QColor(ERROR))
        invalid = catalog["invalid_runs"]
        if invalid:
            notice(self.message, f"Nie udało się zweryfikować {invalid} zapisów.", "warning")
        else:
            notice(self.message, "" if self.rows else "Ten katalog nie zawiera zapisanych audytów.")
        self.update_actions()
