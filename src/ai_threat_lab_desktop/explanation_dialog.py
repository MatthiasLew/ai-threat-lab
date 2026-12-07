"""Consent and ephemeral key input for one report explanation."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QVBoxLayout,
)

from ai_threat_lab.models import ValidationError

from .report_explanation import (
    MODEL,
    PreparedExplanation,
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



def configure_explanation(parent) -> bool:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Pierwsza konfiguracja wyjaśnień")
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(
        "Podaj stawki swojego konta i lokalne limity. Zapis ustawień odbywa się offline. "
        "Klucz podasz dopiero w osobnym oknie podglądu żądania.",
        wrap=True,
    ))
    form = QFormLayout()
    layout.addLayout(form)
    model = QComboBox()
    model.addItem(MODEL)
    form.addRow("Model OpenAI", model)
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
    status = label(wrap=True)
    layout.addWidget(status)

    def save():
        raw = {
            "schema_version": 1,
            "model": model.currentText(),
            "cache_ttl_seconds": 0,
            **{name: entry.text().strip().replace(",", ".") for name, entry in amounts.items()},
            **{name: entry.value() for name, entry in limits.items()},
        }
        try:
            config = validate_explanation_config(raw)
        except ValidationError:
            notice(
                status,
                "Podaj dodatnie stawki i budżet w USD, z maksymalnie 9 miejscami po przecinku.",
                "error",
            )
            return
        try:
            save_explanation_config(config)
        except ValidationError as error:
            notice(status, str(error), "error")
            return
        dialog.accept()

    buttons = QDialogButtonBox()
    cancel = buttons.addButton("Anuluj", QDialogButtonBox.ButtonRole.RejectRole)
    confirm = buttons.addButton("Zapisz lokalnie", QDialogButtonBox.ButtonRole.AcceptRole)
    confirm.setAutoDefault(False)
    cancel.setDefault(True)
    buttons.accepted.connect(save)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    dialog.resize(520, dialog.sizeHint().height())
    return dialog.exec() == QDialog.DialogCode.Accepted


def confirm_explanation(parent, prepared: PreparedExplanation) -> str | None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Wyjaśnij raport przez OpenAI")
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(
        f"OpenAI · {prepared.config.model}\n"
        f"Szacowana rezerwacja lokalna: {prepared.estimate} USD. "
        f"Dzienny limit aplikacji: {prepared.config.daily_budget_usd} USD. "
        "Rozliczenie dostawcy może się różnić. Poniżej jest treść jednego żądania.",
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
    key.setAccessibleName("Osobisty klucz API OpenAI")
    key.setPlaceholderText("Wpisz osobisty klucz API OpenAI")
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
    key.textChanged.connect(lambda value: send.setEnabled(valid_key(value)))
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    dialog.resize(710, 490)
    try:
        if dialog.exec() == QDialog.DialogCode.Accepted and valid_key(key.text()):
            return key.text()
        return None
    finally:
        key.setText("")
