"""Consent and ephemeral key input for one report explanation."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLineEdit, QPlainTextEdit, QVBoxLayout

from .report_explanation import PreparedExplanation, valid_key
from .widgets import label


class PersonalKeyEdit(QLineEdit):
    """Masked input without clipboard or drag-and-drop integration."""

    def keyPressEvent(self, event) -> None:
        for action in (
            QKeySequence.StandardKey.Copy, QKeySequence.StandardKey.Cut,
            QKeySequence.StandardKey.Paste,
        ):
            if event.matches(action):
                event.accept()
                return
        super().keyPressEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.MiddleButton:
            event.accept()
            return
        super().mouseReleaseEvent(event)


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
    layout.addWidget(key)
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
