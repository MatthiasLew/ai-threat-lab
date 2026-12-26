"""Human notes are separate from synthetic, already-saved audit observations."""

import json

import pytest
from test_cli_process import run_cli

from ai_threat_lab.assessment import AssessmentFinding, AssessmentResult
from ai_threat_lab.local_history import load_saved_run
from ai_threat_lab.models import ValidationError
from ai_threat_lab.scan_engine import ScanOptions, ScanService


def fixture_run(tmp_path, name="run", evidence="Synthetic observation A"):
    source = tmp_path / "source.py"
    source.write_text("x = 1", encoding="utf-8")
    run = tmp_path / name
    finding = AssessmentFinding("synthetic", "candidate", evidence, "Manual follow-up")
    ScanService(
        lambda options: AssessmentResult(
            options.target, "python_source", "partial", (finding,), ("Synthetic only",)
        )
    ).run(ScanOptions(str(source)), run)
    source.unlink()
    return run, load_saved_run(run)["report"]["findings"][0]["id"]


def snapshot(run):
    return {p.relative_to(run): p.read_bytes() for p in run.rglob("*") if p.is_file()}


def test_saved_note_round_trip_without_source_or_report_changes(tmp_path):
    run, identifier = fixture_run(tmp_path)
    before = snapshot(run)
    note = tmp_path / "note.json"
    reason = tmp_path / "reason.txt"
    reason.write_text("Reviewed manually; needs more evidence.", encoding="utf-8")
    result = run_cli(
        "review-note",
        run,
        "--finding",
        identifier,
        "--status",
        "reviewed",
        "--reason-file",
        reason,
        "--output",
        note,
    )
    assert result.returncode == 0, result.stderr
    result = run_cli("review-note", run, "--note", note)
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout)
    assert record["status"] == "reviewed"
    assert record["finding_id"] == identifier
    assert record["reason"] == reason.read_text(encoding="utf-8")
    assert snapshot(run) == before
    assert load_saved_run(run)["report"]["summary"]["unique_findings"] == 1
    assert (
        run_cli(
            "review-note",
            run,
            "--finding",
            identifier,
            "--status",
            "reviewed",
            "--reason-file",
            reason,
            "--output",
            note,
        ).returncode
        == 2
    )


def test_note_cannot_follow_new_run_even_with_identical_observation(tmp_path):
    run, identifier = fixture_run(tmp_path)
    other, other_id = fixture_run(tmp_path, "other")
    assert other_id == identifier
    from ai_threat_lab.review_notes import create_note, read_note

    path = tmp_path / "note.json"
    create_note(run, identifier, "to_check", "Manual review pending", path)
    with pytest.raises(ValidationError):
        read_note(other, path)


def test_pdf_and_note_binding_after_report_change(tmp_path):
    from ai_threat_lab.review_notes import create_note, export_note_pdf, read_note, review_binding

    run, identifier = fixture_run(tmp_path)
    note = tmp_path / "note.json"
    before = snapshot(run)
    binding = review_binding(run, identifier)
    create_note(run, identifier, "reviewed", "Uwagi recenzenta", note, expected_binding=binding)
    output = tmp_path / "note.pdf"
    export_note_pdf(run, note, output, finding_id=identifier, expected_binding=binding)
    assert output.read_bytes().startswith(b"%PDF")
    assert snapshot(run) == before
    with pytest.raises(FileExistsError):
        export_note_pdf(run, note, output)
    with pytest.raises(ValidationError):
        export_note_pdf(run, note, run / "inside.pdf")
    (run / "report.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValidationError):
        read_note(run, note)


@pytest.mark.parametrize(
    "status,reason",
    [
        ("unreviewed", "not a stored decision"),
        ("reviewed", ""),
        ("reviewed", "a" * 2001),
        ("reviewed", "bad\x00text"),
        ("reviewed", 4),
    ],
)
def test_invalid_new_note_values(tmp_path, status, reason):
    from ai_threat_lab.review_notes import create_note

    run, identifier = fixture_run(tmp_path)
    path = tmp_path / "note.json"
    with pytest.raises(ValidationError):
        create_note(run, identifier, status, reason, path)
    assert not path.exists()


def test_note_requires_exact_finding_and_dedicated_output(tmp_path):
    from ai_threat_lab.review_notes import create_note, read_note, review_binding

    run, identifier = fixture_run(tmp_path)
    other, _ = fixture_run(tmp_path, "other")
    before = snapshot(run)
    for output in (run / "note.json", other / "new.json", run / "exports" / "note.json"):
        with pytest.raises(ValidationError):
            create_note(run, identifier, "reviewed", "note", output)
    with pytest.raises(ValidationError):
        create_note(run, "unknown", "reviewed", "note", tmp_path / "note.json")
    with pytest.raises(ValidationError):
        create_note(
            run,
            identifier,
            "reviewed",
            "note",
            tmp_path / "note.json",
            expected_binding={"different": "report"},
        )
    with pytest.raises(ValidationError):
        review_binding(tmp_path / "missing", identifier)
    with pytest.raises(ValidationError):
        review_binding(run, identifier, expected_manifest={"changed": True})
    path = tmp_path / "note.json"
    create_note(run, identifier, "to_check", "still needs review", path)
    with pytest.raises(ValidationError):
        read_note(run, path, finding_id="other")
    with pytest.raises(ValidationError):
        read_note(run, path, expected_binding={})
    assert snapshot(run) == before


@pytest.mark.parametrize(
    "field,value",
    [
        ("status", "fixed"),
        ("report_sha256", "0" * 64),
        ("marker_sha256", "0" * 64),
        ("finding_sha256", "0" * 64),
        ("finding_id", 5),
        ("recorded_at", "invalid"),
        ("notice", "verified fix"),
        ("schema_version", 2),
        ("finding_id", "unknown"),
    ],
)
def test_modified_note_not_treated_as_bound(tmp_path, field, value):
    from ai_threat_lab.review_notes import create_note, read_note

    run, identifier = fixture_run(tmp_path)
    path = tmp_path / "note.json"
    note = create_note(run, identifier, "reviewed", "note", path)
    note[field] = value
    path.write_text(json.dumps(note), encoding="utf-8")
    with pytest.raises(ValidationError):
        read_note(run, path)


def test_cli_rejects_bad_options_and_reason_encoding(tmp_path):
    run, identifier = fixture_run(tmp_path)
    reason = tmp_path / "reason.txt"
    reason.write_bytes(b"\xff")
    for args in (
        ("--note", reason, "--status", "reviewed"),
        (),
        (
            "--finding",
            identifier,
            "--status",
            "reviewed",
            "--reason-file",
            reason,
            "--output",
            tmp_path / "note.json",
        ),
    ):
        result = run_cli("review-note", run, *args)
        assert result.returncode == 2


def test_desktop_note_dialog_offline(tmp_path, monkeypatch):
    widgets = pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from ai_threat_lab.review_notes import read_note, review_binding
    from ai_threat_lab_desktop.review_notes_dialog import ReviewNoteDialog

    app = widgets.QApplication.instance() or widgets.QApplication([])
    run, identifier = fixture_run(tmp_path)
    dialog = ReviewNoteDialog(None, run, identifier, review_binding(run, identifier))
    before = snapshot(run)
    note = tmp_path / "review.json"
    pdf = tmp_path / "review.pdf"
    monkeypatch.setattr(widgets.QFileDialog, "getSaveFileName", lambda *a: (str(note), ""))
    dialog.status.setCurrentIndex(1)
    dialog.reason.setPlainText("Testowa uwaga")
    assert not dialog.pdf.isEnabled()
    dialog.save.click()
    assert dialog.pdf.isEnabled()
    assert read_note(run, note)["reason"] == "Testowa uwaga"
    dialog.reason.setPlainText("uncommitted")
    assert not dialog.pdf.isEnabled()
    monkeypatch.setattr(widgets.QFileDialog, "getOpenFileName", lambda *a: (str(note), ""))
    dialog.open.click()
    assert dialog.reason.toPlainText() == "Testowa uwaga"
    monkeypatch.setattr(widgets.QFileDialog, "getSaveFileName", lambda *a: (str(pdf), ""))
    dialog.pdf.click()
    assert pdf.read_bytes().startswith(b"%PDF")
    assert snapshot(run) == before
    dialog.close()
    app.processEvents()


def test_batch_note_is_not_a_bare_report_note(tmp_path):
    from ai_threat_lab.batch_scan import run_batch
    from ai_threat_lab.review_notes import create_note, read_note

    source = tmp_path / "example.py"
    source.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    batch = tmp_path / "batch"
    run_batch([str(source)], batch)
    source.unlink()
    saved = load_saved_run(batch)
    identifier = saved["report"]["findings"][0]["id"]
    before = snapshot(batch)
    path = tmp_path / "batch-note.json"
    create_note(batch, identifier, "reviewed", "Manual note", path)
    assert read_note(batch, path)["run_kind"] == "batch"
    with pytest.raises(ValidationError):
        read_note(batch / "run-01", path)
    with pytest.raises(ValidationError):
        read_note(batch / "report.json", path)
    assert snapshot(batch) == before


def test_marker_changes_during_verification_are_rejected(tmp_path, monkeypatch):
    import ai_threat_lab.review_notes as notes

    run, identifier = fixture_run(tmp_path)
    original = notes.read_regular
    reads = 0

    def change(path, limit):
        nonlocal reads
        data = original(path, limit)
        reads += 1
        return data if reads == 1 else data + b" "

    monkeypatch.setattr(notes, "read_regular", change)
    with pytest.raises(ValidationError, match="marker changed"):
        notes.review_binding(run, identifier)


def test_cli_pdf_export_and_unchanged_note_file(tmp_path):
    run, identifier = fixture_run(tmp_path)
    path = tmp_path / "note.json"
    reason = tmp_path / "reason.txt"
    reason.write_bytes(b"First line\r\nSecond line")
    result = run_cli(
        "review-note",
        run,
        "--finding",
        identifier,
        "--status",
        "to_check",
        "--reason-file",
        reason,
        "--output",
        path,
    )
    assert result.returncode == 0, result.stderr
    before = path.read_bytes()
    output = tmp_path / "pdf.pdf"
    result = run_cli("review-note", run, "--note", path, "--pdf-output", output)
    assert result.returncode == 0, result.stderr
    assert output.read_bytes().startswith(b"%PDF")
    assert path.read_bytes() == before


def test_main_window_opens_review_of_selected_saved_finding(tmp_path, monkeypatch):
    widgets = pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from test_desktop_audit import wait_until_idle

    from ai_threat_lab_desktop import app as desktop

    app = widgets.QApplication.instance() or widgets.QApplication([])
    run, identifier = fixture_run(tmp_path)
    window = desktop.MainWindow(tmp_path / "reports")
    window.load_results(run)
    wait_until_idle(window)
    opened = []

    class Dialog:
        def __init__(self, _parent, run, finding, binding):
            opened.append((run, finding, binding))

        def exec(self):
            return 0

    monkeypatch.setattr(desktop, "ReviewNoteDialog", Dialog)
    assert window.results.review_note.isEnabled()
    window.results.review_note.click()
    wait_until_idle(window)
    assert opened[0][0:2] == (run, identifier)
    window.results.query.setText("non-matching search")
    assert not window.results.review_note.isEnabled()
    window.close()
    app.processEvents()
