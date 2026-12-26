"""Explicit local human-review records for verified saved audit observations.

These records do not change findings, priorities, counts, or validation results.
No original target, provider, or existing note is modified.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from .contracts import fields, timestamp, version
from .dependency_paths import linked
from .local_history import MAX_READ_BYTES, load_saved_run, write_new_report
from .models import ValidationError
from .report_io import read_regular, report_read_budget
from .scan_bundle import digest, document, encoded

STATUSES = ("to_check", "reviewed")
MAX_REASON = 2000
MAX_NOTE_BYTES = 16 * 1024
NOTICE = "Human review note only; not a verified fix, risk decision, or scanner result."
BINDING_FIELDS = {"run_kind", "marker_sha256", "report_sha256", "finding_sha256"}
NOTE_FIELDS = BINDING_FIELDS | {
    "schema_version",
    "finding_id",
    "status",
    "reason",
    "recorded_at",
    "notice",
}


def canonical_digest(value):
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=True).encode("ascii"))


def review_binding(run, finding_id, *, expected_manifest=None):
    """Verify a saved directory and bind an observation, without reading its target."""
    root = Path(run)
    if linked(root) or not root.is_dir():
        raise ValidationError("Review requires a saved run directory without links")
    marker = root / ("batch.json" if (root / "batch.json").exists() else "manifest.json")
    with report_read_budget(MAX_READ_BYTES):
        before = read_regular(marker, 1024 * 1024)
        saved = load_saved_run(root)
        after = read_regular(marker, 1024 * 1024)
    if before != after:
        raise ValidationError("Saved run marker changed during review")
    if saved["kind"] == "scan" and document(before) != saved["manifest"]:
        raise ValidationError("Saved run identity changed during review")
    if expected_manifest is not None and saved.get("manifest") != expected_manifest:
        raise ValidationError("Saved run identity changed; reopen the selected finding")
    report = saved["report"]
    matches = [row for row in report["findings"] if row["id"] == finding_id]
    if len(matches) != 1:
        raise ValidationError("Finding is not present in the verified saved report")
    return {
        "run_kind": saved["kind"],
        "marker_sha256": digest(before),
        "report_sha256": canonical_digest(report),
        "finding_sha256": canonical_digest(matches[0]),
    }


def _validate_text(status, reason):
    if status not in STATUSES:
        raise ValidationError("Review status must be to_check or reviewed")
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > MAX_REASON
        or any(not c.isprintable() and c != "\n" for c in reason)
    ):
        raise ValidationError("Provide a nonempty plain-text review reason up to 2000 characters")


def _separate_output(run, output):
    path = Path(output).resolve()
    if path.is_relative_to(Path(run).resolve()):
        raise ValidationError("Review notes must stay outside the saved run")
    if any(
        (p / marker).exists() for p in path.parents for marker in ("manifest.json", "batch.json")
    ):
        raise ValidationError("Review output must stay outside saved run directories")


def create_note(run, finding_id, status, reason, output, *, expected_binding=None):
    """Create one immutable note file; never implicitly replace earlier decisions."""
    _validate_text(status, reason)
    _separate_output(run, output)
    binding = review_binding(run, finding_id)
    if expected_binding is not None and binding != expected_binding:
        raise ValidationError("Saved report changed; reopen the selected finding")
    note = {
        "schema_version": 1,
        **binding,
        "finding_id": finding_id,
        "status": status,
        "reason": reason,
        "recorded_at": datetime.now(UTC).isoformat(),
        "notice": NOTICE,
    }
    write_new_report(output, encoded(note))
    return note


def read_note(run, path, *, finding_id=None, expected_binding=None):
    """Refuse stale or unrelated notes, including identical findings in later runs."""
    note = document(read_regular(path, MAX_NOTE_BYTES))
    fields(note, NOTE_FIELDS)
    version(note)
    _validate_text(note["status"], note["reason"])
    timestamp(note["recorded_at"], "review timestamp")
    if note["notice"] != NOTICE or not isinstance(note["finding_id"], str):
        raise ValidationError("Invalid review note")
    if finding_id is not None and note["finding_id"] != finding_id:
        raise ValidationError("Review note belongs to a different finding")
    binding = review_binding(run, note["finding_id"])
    if any(note[key] != binding[key] for key in BINDING_FIELDS) or (
        expected_binding is not None and binding != expected_binding
    ):
        raise ValidationError("Review note does not match the verified saved run")
    return note


def export_note_pdf(run, path, output, *, finding_id=None, expected_binding=None):
    """Export a separate, verified-again human note; never add it to AI evidence."""
    from .pdf_writer import PDFDocument

    _separate_output(run, output)
    note = read_note(run, path, finding_id=finding_id, expected_binding=expected_binding)
    pdf = PDFDocument()
    pdf.new_page()
    rows = (
        "AI Threat Lab - Human review note",
        NOTICE,
        f"Status: {note['status']}",
        f"Recorded: {note['recorded_at']}",
        f"Finding ID: {note['finding_id']}",
        f"Saved marker SHA-256: {note['marker_sha256']}",
        f"Report SHA-256: {note['report_sha256']}",
        f"Finding SHA-256: {note['finding_sha256']}",
        "Reason:",
        note["reason"],
    )
    for row in rows:
        pdf.draw_text_block(pdf.margin_x, pdf.cursor_y, row, pdf.content_width)
        pdf.cursor_y -= 7
    write_new_report(output, pdf.render())
