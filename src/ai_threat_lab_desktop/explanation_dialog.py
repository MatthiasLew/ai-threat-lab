"""Consent and ephemeral key input for one report explanation."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QVBoxLayout,
)

from ai_threat_lab.models import ValidationError

from .explanation_diagnostics import ExplanationDiagnostics
from .report_explanation import (
    MODELS,
    PROVIDERS,
    ExplanationConfigMissing,
    PreparedExplanation,
    load_explanation_config,
    save_explanation_config,
    valid_key,
    validate_explanation_config,
)
from .widgets import button, label, notice


class PersonalKeyEdit(QLineEdit):
    """Masked input that permits paste only through an explicit gesture."""

    def keyPressEvent(self, event) -> None:
        shortcut = QKeySequence.StandardKey
        if event.matches(shortcut.Paste):
            self.paste()
        elif not (event.matches(shortcut.Copy) or event.matches(shortcut.Cut)):
            super().keyPressEvent(event)
            return
        event.accept()

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.MiddleButton:
            event.accept()
            return
        super().mouseReleaseEvent(event)



def choose_explanation_provider(parent, providers: tuple[str, ...]) -> str | None:
    names = {PROVIDERS[provider]: provider for provider in providers}
    name, accepted = QInputDialog.getItem(
        parent, "Dostawca wyjaśnienia", "Wybierz dostawcę:", ["Wybierz…", *names],
        editable=False,
    )
    return names.get(name) if accepted else None


def configure_explanation(parent, *, editing: bool = False) -> str | None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(
        "Ustawienia wyjaśnień" if editing else "Pierwsza konfiguracja wyjaśnień"
    )
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(
        "Raport powstaje lokalnie. Wybierz dostawcę opcjonalnego wyjaśnienia i podaj "
        "stawki swojego konta. Zapis odbywa się offline. Klucz podasz dopiero przy żądaniu.",
        wrap=True,
    ))
    form = QFormLayout()
    layout.addLayout(form)
    provider = QComboBox()
    provider.setObjectName("explanationProvider")
    provider.addItem("Wybierz dostawcę…", None)
    for identifier, name in PROVIDERS.items():
        provider.addItem(name, identifier)
    form.addRow("Dostawca", provider)
    model = QComboBox()
    model.setObjectName("explanationModel")
    form.addRow("Identyfikator modelu", model)
    amounts = {}
    for field, caption in (
        ("input_usd_per_million", "Wejście (USD za 1 mln tokenów)"),
        ("output_usd_per_million", "Wyjście (USD za 1 mln tokenów)"),
        ("daily_budget_usd", "Dzienny budżet lokalny (USD)"),
    ):
        entry = QLineEdit()
        entry.setObjectName(field)
        entry.setMaxLength(32)
        form.addRow(caption, entry)
        amounts[field] = entry
    limits = {}
    defaults = {}
    for field, caption, minimum, maximum, default in (
        ("max_input_bytes", "Limit wejścia (bajty)", 256, 100000, 12000),
        ("max_output_tokens", "Limit odpowiedzi (tokeny)", 16, 4096, 600),
        ("max_calls_per_day", "Limit żądań dziennie", 1, 10000, 1),
    ):
        entry = QSpinBox()
        entry.setRange(minimum, maximum)
        entry.setValue(default)
        form.addRow(caption, entry)
        limits[field] = entry
        defaults[field] = default
    status = label(wrap=True)
    layout.addWidget(status)

    saved_provider = None
    previous = None
    original_config = None

    def clear_model_rates():
        for name in ("input_usd_per_million", "output_usd_per_million"):
            amounts[name].clear()

    def load_selected():
        nonlocal previous, original_config
        selected = provider.currentData()
        previous = original_config = None
        model.clear()
        model.addItem("Wybierz model…", None)
        for identifier in MODELS.get(selected, ()):
            model.addItem(identifier, identifier)
        for entry in amounts.values():
            entry.clear()
        for name, entry in limits.items():
            entry.setValue(defaults[name])
        notice(status, "")
        confirm.setEnabled(bool(selected))
        if not selected or not editing:
            return
        try:
            original_config, previous = load_explanation_config(selected)
        except ExplanationConfigMissing:
            return
        except ValidationError as error:
            notice(status, str(error), "error")
            confirm.setEnabled(False)
            return
        model.setCurrentIndex(model.findData(original_config.model))
        for name, entry in amounts.items():
            entry.setText(getattr(original_config, name))
        for name, entry in limits.items():
            entry.setValue(getattr(original_config, name))

    def save():
        nonlocal saved_provider
        selected = provider.currentData()
        selected_model = model.currentData()
        if not selected or not selected_model:
            notice(status, "Wybierz dostawcę i model.", "error")
            return
        raw = {
            "schema_version": 1,
            "model": selected_model,
            "cache_ttl_seconds": 0,
            "namespace": original_config.namespace if original_config else "default",
            **{name: entry.text().strip().replace(",", ".") for name, entry in amounts.items()},
            **{name: entry.value() for name, entry in limits.items()},
        }
        try:
            config = validate_explanation_config(raw, selected)
        except ValidationError:
            notice(
                status,
                "Podaj dodatnie stawki i budżet w USD, z maksymalnie 9 miejscami po przecinku.",
                "error",
            )
            return
        try:
            save_explanation_config(config, selected, previous=previous)
        except ValidationError as error:
            notice(status, str(error), "error")
            return
        saved_provider = selected
        dialog.accept()

    buttons = QDialogButtonBox()
    cancel = buttons.addButton("Anuluj", QDialogButtonBox.ButtonRole.RejectRole)
    confirm = buttons.addButton("Zapisz lokalnie", QDialogButtonBox.ButtonRole.AcceptRole)
    confirm.setAutoDefault(False)
    cancel.setDefault(True)
    buttons.accepted.connect(save)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    provider.currentIndexChanged.connect(load_selected)
    model.currentIndexChanged.connect(clear_model_rates)
    load_selected()
    dialog.resize(555, dialog.sizeHint().height())
    dialog.exec()
    return saved_provider


def confirm_explanation(parent, prepared: PreparedExplanation) -> str | None:
    dialog = QDialog(parent)
    provider_name = PROVIDERS[prepared.provider]
    dialog.setWindowTitle(f"Wyjaśnij raport przez {provider_name}")
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(
        f"{provider_name} · {prepared.config.model}\n"
        f"POST {prepared.destination}\n"
        f"Szacowana rezerwacja lokalna: {prepared.estimate} USD. "
        f"Dzienny limit aplikacji: {prepared.config.daily_budget_usd} USD. "
        "Rozliczenie dostawcy, w tym tokeny rozumowania, może się różnić od rezerwacji. "
        "Poniżej jest treść jednego żądania.",
        wrap=True,
    ))
    preview = QPlainTextEdit(prepared.payload.decode("utf-8"))
    preview.setReadOnly(True)
    preview.setAccessibleName("Treść żądania bez nagłówka uwierzytelnienia")
    layout.addWidget(preview)
    key = PersonalKeyEdit()
    key.setEchoMode(QLineEdit.EchoMode.Password)
    key.setInputMethodHints(
        Qt.InputMethodHint.ImhHiddenText | Qt.InputMethodHint.ImhSensitiveData
        | Qt.InputMethodHint.ImhNoPredictiveText,
    )
    key.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
    key.setAcceptDrops(False)
    key.setMaxLength(256)
    key.setAccessibleName(f"Osobisty klucz API · {provider_name}")
    key.setPlaceholderText(f"Wpisz osobisty klucz API · {provider_name}")
    paste = button("Wklej klucz")
    paste.setAutoDefault(False)
    paste.clicked.connect(key.paste)
    key_row = QHBoxLayout()
    key_row.addWidget(key, 1)
    key_row.addWidget(paste)
    layout.addLayout(key_row)
    buttons = QDialogButtonBox()
    cancel = buttons.addButton("Anuluj", QDialogButtonBox.ButtonRole.RejectRole)
    send = buttons.addButton("Wyślij jedno żądanie", QDialogButtonBox.ButtonRole.AcceptRole)
    send.setAutoDefault(False)
    send.setEnabled(False)
    cancel.setDefault(True)
    cancel.setFocus()
    key.textChanged.connect(lambda value: send.setEnabled(valid_key(value, prepared.provider)))
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    dialog.resize(710, 490)
    try:
        if (
            dialog.exec() == QDialog.DialogCode.Accepted
            and valid_key(key.text(), prepared.provider)
        ):
            return key.text()
        return None
    finally:
        key.setText("")


def show_explanation_failure(parent, facts: ExplanationDiagnostics) -> None:
    summaries = {
        "report": (
            "Nie można przygotować danych z raportu.",
            "Otwórz zweryfikowany raport z obsługiwanym ustaleniem HTML.",
        ),
        "configuration": (
            "Lokalna konfiguracja lub podgląd wymaga sprawdzenia.",
            "Sprawdź ustawienia dostawcy, model i limity w aplikacji.",
        ),
        "input": (
            "Nie udało się przygotować treści w ramach ustawień.",
            "Sprawdź limit wejścia w ustawieniach wyjaśnień.",
        ),
        "budget": (
            "Lokalny budżet lub limit żądań wstrzymał próbę.",
            "Sprawdź budżet i wykorzystanie dziennego limitu aplikacji.",
        ),
        "auth": (
            "Dostawca zgłosił problem z uwierzytelnieniem lub dostępem.",
            "Sprawdź uprawnienia klucza do wybranego modelu.",
        ),
        "rate": (
            "Dostawca zgłosił ograniczenie użycia.",
            "Sprawdź limity i stan rozliczeń w panelu dostawcy.",
        ),
        "rejection": (
            "Dostawca odrzucił żądanie lub wybrany model.",
            "Sprawdź dostępność wybranego modelu w swoim projekcie.",
        ),
        "timeout": (
            "Przekroczono czas oczekiwania.",
            "Sprawdź stan żądania w panelu dostawcy przed kolejną próbą.",
        ),
        "connection": (
            "Wystąpił problem z połączeniem.",
            "Sprawdź połączenie, w tym działanie DNS i HTTPS.",
        ),
        "malformed": (
            "Nie udało się zweryfikować odpowiedzi lub danych o użyciu.",
            "Sprawdź stan wybranego modelu i rozliczenia w panelu dostawcy.",
        ),
        "response_limit": (
            "Dane o użyciu przekraczają zaplanowany limit tokenów.",
            "Porównaj wykorzystanie zapisane w aplikacji z panelem dostawcy.",
        ),
        "ledger": (
            "Nie udało się odczytać lub zarezerwować kosztu lokalnie.",
            "Sprawdź, czy aplikacja ma dostęp do lokalnego rejestru kosztów.",
        ),
        "ledger_write": (
            "Zapis wykorzystania w lokalnym rejestrze jest niepotwierdzony.",
            "Porównaj rejestr kosztów z panelem dostawcy przed kolejną próbą.",
        ),
        "pending": (
            "Poprzednia próba ma nierozliczoną rezerwację.",
            "Porównaj lokalną rezerwację z panelem dostawcy.",
        ),
        "redirect": (
            "Dostawca zwrócił przekierowanie.",
            "Sprawdź status usługi u dostawcy.",
        ),
        "server": (
            "Dostawca zwrócił błąd serwera.",
            "Sprawdź status usługi u dostawcy.",
        ),
        "unknown": (
            "Przyczyna błędu pozostaje nieustalona.",
            "Sprawdź stan aplikacji i panel dostawcy przed kolejną próbą.",
        ),
    }
    stages = {
        "report": "Weryfikacja raportu",
        "configuration": "Odczyt ustawień",
        "preparation": "Przygotowanie podglądu lub treści",
        "reservation": "Lokalny rejestr i rezerwacja",
        "transport": "Połączenie z dostawcą",
        "response": "Odbiór lub weryfikacja odpowiedzi",
        "receipt": "Zapis wykorzystania w lokalnym rejestrze",
    }
    requests = {
        "none": "Nie wysłano żądania do dostawcy.",
        "attempted": "Podjęto próbę połączenia. Wynik u dostawcy jest nieznany.",
        "received": "Otrzymano odpowiedź HTTP.",
        "unknown": "Stan żądania jest nieznany.",
    }
    reservations = {
        "none": "Ta próba nie utworzyła rezerwacji.",
        "held": "Rezerwacja tej próby pozostała nierozliczona.",
        "previous": "Nierozliczona rezerwacja dotyczy poprzedniej próby.",
        "recorded": "Zapisano wykorzystanie zamiast rezerwacji.",
    }
    summary, action = summaries.get(facts.category, summaries["unknown"])
    lines = [
        f"Etap · {stages.get(facts.stage, 'Nieustalony')}",
        f"Rozpoznanie · {summary}",
        f"Żądanie · {requests.get(facts.request, requests['unknown'])}",
    ]
    if facts.provider in PROVIDERS:
        lines.append(f"Dostawca · {PROVIDERS[facts.provider]}")
        if facts.model in MODELS[facts.provider]:
            lines.append(f"Model · {facts.model}")
    if type(facts.status) is int and 100 <= facts.status <= 599:
        lines.append(f"HTTP · {facts.status}")
    if facts.reservation in reservations:
        lines.append(f"Rejestr · {reservations[facts.reservation]}")
    lines.append(f"Co zrobić · {action}")

    dialog = QDialog(parent)
    dialog.setWindowTitle("Nie uzyskano wyjaśnienia")
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(summary, wrap=True))
    details = label("\n".join(lines), wrap=True)
    details.setTextFormat(Qt.TextFormat.PlainText)
    details.setObjectName("explanationDiagnosticDetails")
    details.hide()
    layout.addWidget(details)
    actions = QHBoxLayout()
    more = button("Więcej informacji")
    more.setCheckable(True)
    more.setAutoDefault(False)

    def toggle(expanded):
        details.setVisible(expanded)
        more.setText("Mniej informacji" if expanded else "Więcej informacji")
        dialog.adjustSize()

    more.toggled.connect(toggle)
    actions.addWidget(more)
    actions.addStretch()
    close = button("Zamknij")
    close.setDefault(True)
    close.clicked.connect(dialog.accept)
    actions.addWidget(close)
    layout.addLayout(actions)
    dialog.setMinimumWidth(470)
    dialog.exec()
