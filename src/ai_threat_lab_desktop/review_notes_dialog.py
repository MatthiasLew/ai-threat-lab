"""Explicit, separate local reviewer records. Never attach these to AI explanations."""

from pathlib import Path

from PySide6.QtWidgets import QDialog, QFileDialog, QHBoxLayout, QPlainTextEdit, QVBoxLayout

from ai_threat_lab.review_notes import create_note, export_note_pdf, read_note

from .widgets import ComboBox, button, label, notice


class ReviewNoteDialog(QDialog):
    def __init__(self, parent, run, finding_id, binding):
        super().__init__(parent)
        self.run = run
        self.finding_id = finding_id
        self.binding = binding
        self.saved_path = None
        self.setWindowTitle("Notatka recenzenta")
        self.resize(620, 420)
        layout = QVBoxLayout(self)
        layout.addWidget(label("Notatka recenzenta", "heading"))
        layout.addWidget(
            label(
                "Osobny zapis uwag człowieka. Nie zmienia ustalenia ani jego priorytetu. "
                "Plik pozostaje lokalny; nie jest częścią wyjaśnień AI.",
                wrap=True,
            )
        )
        self.state = label("Brak wczytanej notatki · status nieustalony", wrap=True)
        layout.addWidget(self.state)
        self.status = ComboBox()
        self.status.addItem("Do sprawdzenia", "to_check")
        self.status.addItem("Przejrzane", "reviewed")
        layout.addWidget(self.status)
        self.reason = QPlainTextEdit()
        self.reason.setPlaceholderText("Uzasadnienie, maks. 2000 znaków")
        self.reason.setAccessibleName("Uzasadnienie recenzenta")
        layout.addWidget(self.reason, 1)
        self.error = label(wrap=True)
        layout.addWidget(self.error)
        actions = QHBoxLayout()
        self.open = button("Wczytaj JSON…")
        self.save = button("Zapisz nowy JSON…", "primary")
        self.pdf = button("PDF zapisanej notatki…")
        close = button("Zamknij")
        for item in (self.open, self.save, self.pdf, close):
            actions.addWidget(item)
        layout.addLayout(actions)
        self.pdf.setEnabled(False)
        self.open.clicked.connect(self.open_note)
        self.save.clicked.connect(self.save_note)
        self.pdf.clicked.connect(self.export_pdf)
        close.clicked.connect(self.reject)
        self.reason.textChanged.connect(self.mark_unsaved)
        self.status.currentIndexChanged.connect(self.mark_unsaved)

    def mark_unsaved(self):
        self.saved_path = None
        self.pdf.setEnabled(False)
        self.state.setText("Zmiany niezapisane")

    def show_note(self, path, note):
        self.reason.setPlainText(note["reason"])
        self.status.setCurrentIndex(self.status.findData(note["status"]))
        self.saved_path = Path(path)
        self.pdf.setEnabled(True)
        self.state.setText("Zapis lokalny · " + note["recorded_at"])
        notice(self.error, "Notatka powiązana z dokładnym ustaleniem.", "info")

    def open_note(self):
        selected, _ = QFileDialog.getOpenFileName(self, "Wczytaj notatkę", "", "JSON (*.json)")
        if not selected:
            return
        try:
            note = read_note(
                self.run,
                selected,
                finding_id=self.finding_id,
                expected_binding=self.binding,
            )
        except (OSError, ValueError) as error:
            notice(self.error, str(error), "error")
            return
        self.show_note(selected, note)

    def save_note(self):
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Zapisz nową notatkę",
            "",
            "JSON (*.json)",
        )
        if not selected:
            return
        path = Path(selected)
        if path.suffix.lower() != ".json":
            path = path.with_name(path.name + ".json")
        try:
            note = create_note(
                self.run,
                self.finding_id,
                self.status.currentData(),
                self.reason.toPlainText(),
                path,
                expected_binding=self.binding,
            )
        except (OSError, ValueError) as error:
            notice(self.error, str(error), "error")
            return
        self.show_note(path, note)

    def export_pdf(self):
        if self.saved_path is None:
            return
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Eksportuj osobną notatkę PDF",
            "",
            "PDF (*.pdf)",
        )
        if not selected:
            return
        path = Path(selected)
        if path.suffix.lower() != ".pdf":
            path = path.with_name(path.name + ".pdf")
        try:
            export_note_pdf(
                self.run,
                self.saved_path,
                path,
                finding_id=self.finding_id,
                expected_binding=self.binding,
            )
        except (OSError, ValueError) as error:
            notice(self.error, str(error), "error")
            return
        notice(self.error, "Osobny plik PDF zapisany.", "info")
