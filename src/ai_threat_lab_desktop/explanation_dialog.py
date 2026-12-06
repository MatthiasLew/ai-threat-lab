"""Consent and ephemeral key input for one report explanation."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QVBoxLayout,
)

from .report_explanation import PreparedExplanation, valid_key
from .widgets import button, label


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
