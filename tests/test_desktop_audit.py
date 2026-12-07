"""Exercise the optional Qt client through its buttons and the real offline API."""

from threading import Event
from time import monotonic, sleep

import pytest


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    widgets = pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from ai_threat_lab_desktop import app as desktop_app

    app = widgets.QApplication.instance() or widgets.QApplication([])
    desktop_app.apply_theme(app)
    window = desktop_app.MainWindow(tmp_path / "reports")
    window.show()
    errors = []
    monkeypatch.setattr(window, "show_error", errors.append)
    yield window, errors
    wait_until_idle(window)
    window.close()


def wait_until_idle(window):
    wait_for(lambda: window.task is None)


def wait_for(predicate):
    from PySide6.QtWidgets import QApplication

    deadline = monotonic() + 10
    while not predicate() and monotonic() < deadline:
        QApplication.processEvents()
        sleep(0.01)
    assert predicate()


def test_desktop_audit_export_and_history_comparison(desktop, tmp_path, monkeypatch):
    from PySide6.QtCore import QItemSelectionModel
    from PySide6.QtWidgets import QFileDialog

    window, errors = desktop
    project = tmp_path / "project"
    project.mkdir()
    source = project / "example.py"
    source.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    window.audit.target.setText(str(project))
    window.audit.preview.click()
    wait_until_idle(window)
    assert "Inwentaryzacja zależności" in window.audit.scope_text.text()
    window.audit.start.click()
    wait_until_idle(window)
    assert not errors
    assert window.views.currentIndex() == 1
    assert window.results.table.rowCount() >= 1
    assert "Dowód" in window.results.details.toPlainText()
    window.results.query.setText("unmatched-query")
    assert window.results.table.rowCount() == 0
    window.results.query.clear()

    output = tmp_path / "raport.pdf"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *a, **k: (str(output), "PDF (*.pdf)"),
    )
    dialogs = []
    monkeypatch.setattr(window, "message_dialog", lambda *args: dialogs.append(args))
    window.results.export.click()
    wait_until_idle(window)
    assert dialogs[0][0] == "Raport zapisany"
    assert output.read_bytes().startswith(b"%PDF")

    window.select_page(0)
    source.write_text("import requests\nrequests.get(url, verify=True)\n", encoding="utf-8")
    window.audit.start.click()
    wait_until_idle(window)
    window.select_page(2)
    wait_until_idle(window)
    assert window.history.table.rowCount() == 2
    window.history.table.selectRow(0)
    window.history.open.click()
    wait_until_idle(window)
    assert window.views.currentIndex() == 1
    window.select_page(2)
    selection = window.history.table.selectionModel()
    flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
    selection.select(window.history.table.model().index(1, 0), flags)
    assert window.history.compare.isEnabled()
    comparison = []
    monkeypatch.setattr(window, "text_dialog", lambda *args: comparison.append(args))
    window.history.compare.click()
    wait_until_idle(window)
    assert not errors
    assert "Niewykryte ponownie (1)" in comparison[0][2]


def test_desktop_reports_invalid_input_and_cancels_without_saving(desktop, tmp_path, monkeypatch):
    from ai_threat_lab_desktop import app as desktop_app

    window, errors = desktop
    window.audit.preview.click()
    wait_until_idle(window)
    assert window.audit.message.property("role") == "error"
    assert window.audit.target.property("invalid") is True
    assert "Wybierz folder" in window.audit.field_messages["target"].text()

    project = tmp_path / "project"
    project.mkdir()
    release = Event()
    run_audit = desktop_app.run_audit

    def wait_for_cancel(*args, **kwargs):
        assert release.wait(5)
        return run_audit(*args, **kwargs)

    monkeypatch.setattr(desktop_app, "run_audit", wait_for_cancel)
    window.audit.target.setText(str(project))
    window.audit.start.click()
    try:
        wait_for(window.audit.cancel.isVisible)
        window.audit.cancel.click()
    finally:
        release.set()
    wait_until_idle(window)
    assert not errors
    assert "anulowany" in window.audit.message.text()
    assert not (tmp_path / "reports").exists()


def test_desktop_marks_invalid_output_and_dkim_and_displays_empty_failure(
    desktop, tmp_path, monkeypatch,
):
    from ai_threat_lab_desktop import app as desktop_app

    window, _ = desktop
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("domain"))
    window.audit.target.setText("example.org")
    window.audit.dkim.setText("bad selector")
    window.audit.preview.click()
    wait_until_idle(window)
    assert window.audit.dkim.property("invalid") is True
    assert window.audit.field_messages["dkim"].isVisible()
    window.audit.dkim.setText("test")
    assert window.audit.dkim.property("invalid") is False
    assert not window.audit.field_messages["dkim"].isVisible()

    project = tmp_path / "project"
    project.mkdir()
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("project"))
    window.audit.target.setText(str(project))
    window.audit.output.setText(str(project / "reports"))
    window.audit.start.click()
    wait_until_idle(window)
    assert window.audit.output.property("invalid") is True
    assert "wewnątrz skanowanego projektu" in window.audit.field_messages["output"].text()
    window.audit.output.setText(str(tmp_path / "reports"))
    assert window.audit.output.property("invalid") is False

    def fail_without_details(*args, **kwargs):
        raise RuntimeError()

    monkeypatch.setattr(desktop_app, "run_audit", fail_without_details)
    window.audit.start.click()
    wait_until_idle(window)
    assert window.audit.message.isVisible()
    assert "Audyt nie powiódł się" in window.audit.message.text()


def test_desktop_failed_collector_explains_empty_results(desktop, monkeypatch):
    from ai_threat_lab import gui_api
    from ai_threat_lab.providers import ProviderError

    window, errors = desktop

    def unavailable(_):
        raise ProviderError("Service unavailable")

    monkeypatch.setattr(gui_api, "assessor", unavailable)
    monkeypatch.setattr(window, "confirm_network", lambda _: True)
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("gmail"))
    window.audit.target.setText("test@gmail.com")
    window.audit.start.click()
    wait_until_idle(window)
    assert not errors
    assert window.views.currentIndex() == 1
    assert "Analiza celu" in window.results.status.text()
    assert "z błędami" in window.results.detail_title.text()
    assert "GMAIL_ACCESS_TOKEN" in window.results.details.toPlainText()


def test_desktop_target_modes_and_offline_plan(desktop, tmp_path):
    window, errors = desktop
    project = tmp_path / "project"
    project.mkdir()
    sample = tmp_path / "example.py"
    sample.touch()
    email = tmp_path / "message.eml"
    email.touch()
    logs = tmp_path / "events.ssh.jsonl"
    logs.touch()
    cases = (
        ("project", str(project), "Inwentaryzacja zależności", False),
        ("file", str(sample), "Analiza statyczna kodu Python", False),
        ("github", "example/project", "jednego commita", True),
        ("website", "https://example.org", "odpowiedzi HTTPS", True),
        ("domain", "example.org", "DMARC", True),
        ("email", str(email), "załączników", False),
        ("gmail", "test@gmail.com", "filtry Gmail", True),
        ("logs", str(logs), "OpenSSH", False),
        ("other", "mail-domain:example.org", "DMARC", True),
    )
    assert window.audit.mode.count() == len(cases)
    for mode, target, tool, remote in cases:
        window.audit.mode.setCurrentIndex(window.audit.mode.findData(mode))
        window.audit.target.setText(target)
        window.audit.preview.click()
        wait_until_idle(window)
        assert tool in window.audit.scope_text.text()
        assert window.audit.disclosure.isVisible() == remote
    assert not errors


def test_desktop_remote_scan_requires_exact_consent(desktop, monkeypatch):
    from ai_threat_lab_desktop import app as desktop_app

    window, errors = desktop
    confirmations = []
    runs = []
    saved = []
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("domain"))
    window.audit.target.setText("example.org")
    window.audit.dkim.setText("test")
    monkeypatch.setattr(window, "confirm_network", lambda plan: confirmations.append(plan) or False)
    monkeypatch.setattr(desktop_app, "run_audit", lambda options, *_a, **_kw: runs.append(options))
    monkeypatch.setattr(window, "audit_saved", saved.append)
    window.audit.start.click()
    wait_until_idle(window)
    assert confirmations[0]["network_destinations"] == ["cloudflare-dns.com"]
    assert not confirmations[0]["network_called"]
    assert not runs

    monkeypatch.setattr(window, "confirm_network", lambda _: True)
    window.audit.start.click()
    wait_until_idle(window)
    assert not errors
    assert len(saved) == 1
    assert runs[0].allowed_hosts == ("example.org",)
    assert runs[0].network and runs[0].dkim_selector == "test"


@pytest.mark.parametrize(("response_notice", "failed", "title", "details"), [
    (None, False, "Brak ustaleń w sprawdzonej odpowiedzi HTTPS", "jednej odpowiedzi"),
    ("Non-200 response body unchecked.", False, "treść HTTP niezbadana", "inny niż HTTP 200"),
    ("HTML body read incomplete or failed; body unchecked.", False, "treść HTTP niezbadana",
     "Niepełny lub nieudany"),
    ("Response is not unambiguously declared text/html; body unchecked.", False,
     "treść HTTP niezbadana", "text/html"),
    ("Non-200 response body unchecked.", True, "Audyt zakończył się z błędami",
     "Brak podstaw do oceny strony"),
])
def test_offline_website_result_states(desktop, tmp_path, monkeypatch, response_notice,
                                       failed, title, details):
    from ai_threat_lab_desktop import app as desktop_app

    window, errors = desktop
    target = "https://offline.example.invalid/"
    notices = ["Only one HTTPS response was checked; redirects are not followed."]
    if response_notice:
        notices.append(response_notice)
    result = {
        "detailed_findings": [],
        "failed_components": ["target_assessment"] if failed else [],
        "scope": {"target": target, "target_kind": "website"},
        "summary": {"triage_counts": {}, "unique_findings": 0},
        "not_checked": [{"notice": notice} for notice in notices],
    }
    monkeypatch.setattr(desktop_app, "get_audit_results", lambda *_args, **_kwargs: result)
    window.load_results(tmp_path / "fixture")
    wait_until_idle(window)
    assert not errors
    assert title in window.results.detail_title.text()
    assert details in window.results.details.toPlainText()
    if response_notice and not failed:
        assert "Nie zbadano treści odpowiedzi HTTP" in window.results.status.text()


@pytest.mark.parametrize("variant", ["normal", "malformed", "oversized"])
def test_offline_saved_email_result_states(desktop, tmp_path, monkeypatch, variant):
    import socket

    def unexpected(*_args, **_kwargs):
        pytest.fail("local .eml inspection attempted a network request")

    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    window, errors = desktop
    sample = tmp_path / "fixture.eml"
    content = {
        "normal": (b"From: fixture@example.invalid\r\nSubject: Local fixture\r\n"
                   b"\r\nSimple text.\r\n"),
        "malformed": b"From: fixture@example.invalid\r\nBroken header\r\n\r\nSimple text.\r\n",
        "oversized": b" " * (1024 * 1024 + 1),
    }[variant]
    sample.write_bytes(content)
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("email"))
    window.audit.target.setText(str(sample))
    window.audit.start.click()
    wait_until_idle(window)
    assert not errors
    assert window.views.currentIndex() == 1
    assert sample.read_bytes() == content
    if variant == "normal":
        assert window.results.detail_title.text() == "Brak ustaleń w lokalnym pliku .eml"
        assert "nie potwierdzają nadawcy" in window.results.details.toPlainText()
    elif variant == "malformed":
        assert any(
            finding["rule_code"] == "message_format"
            for finding in window.loaded_results["detailed_findings"]
        )
    else:
        assert window.loaded_results["failed_components"] == ["target_assessment"]
        assert ".eml" in window.results.details.toPlainText()


def test_offline_test_eml_export_roundtrip(desktop, tmp_path, monkeypatch):
    import socket
    from email import policy
    from email.parser import BytesParser

    from PySide6.QtWidgets import QFileDialog

    def unexpected(*_args, **_kwargs):
        pytest.fail("local test email attempted a network request")

    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    window, errors = desktop
    assert window.audit.save_test_eml.isHidden()
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("email"))
    assert not window.audit.save_test_eml.isHidden()

    selected = tmp_path / "lokalny-test"
    sample = selected.with_suffix(".eml")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **kw: (str(selected), ""))
    window.audit.save_test_eml.click()
    assert not errors
    assert window.task is None
    assert window.audit.target.text() == str(sample)
    assert "Wiadomość nie została wysłana." in window.audit.message.text()
    assert not selected.exists()

    content = sample.read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(content)
    assert not message.defects
    assert message["From"] == "nadawca@example.invalid"
    assert message["To"] == "odbiorca@example.invalid"
    assert message["Subject"] == "Lokalny test AI Threat Lab"
    assert not message.is_multipart()
    assert message.get_content_type() == "text/plain"
    assert message.get_content().strip() == (
        "To przykładowa wiadomość do lokalnego testu. Nie została wysłana."
    )

    window.audit.start.click()
    wait_until_idle(window)
    assert not errors
    assert window.views.currentIndex() == 1
    assert window.results.detail_title.text() == "Brak ustaleń w lokalnym pliku .eml"
    assert sample.read_bytes() == content


@pytest.mark.parametrize("existing", [False, True], ids=["cancel", "existing-file"])
def test_offline_test_eml_preserves_existing_input(desktop, tmp_path, monkeypatch, existing):
    from PySide6.QtWidgets import QFileDialog

    window, errors = desktop
    window.audit.mode.setCurrentIndex(window.audit.mode.findData("email"))
    window.audit.target.setText("poprzedni.eml")
    destination = tmp_path / "lokalny-test.eml"
    if existing:
        destination.write_bytes(b"original file")
    selected = str(destination) if existing else ""
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **kw: (selected, ""))

    window.audit.save_test_eml.click()

    assert window.task is None
    assert window.audit.target.text() == "poprzedni.eml"
    if existing:
        assert [str(error) for error in errors] == ["Plik już istnieje. Wybierz inną nazwę."]
        assert destination.read_bytes() == b"original file"
    else:
        assert not errors
        assert list(tmp_path.glob("*.eml")) == []


@pytest.mark.parametrize("failed", [False, True])
def test_offline_website_scope_notice_count(desktop, tmp_path, monkeypatch, failed):
    from PySide6.QtWidgets import QLabel

    from ai_threat_lab_desktop import app as desktop_app

    window, errors = desktop
    scope_notices = [f"Static scope limit {index}" for index in range(1, 9)]
    response_notices = [f"Unsupported response feature {index}" for index in range(1, 4)]
    notices = scope_notices + response_notices
    result = {
        "detailed_findings": [],
        "failed_components": ["target_assessment"] if failed else [],
        "scope": {"target": "https://fixture.example.invalid/", "target_kind": "website"},
        "summary": {"triage_counts": {}, "unique_findings": 0},
        "not_checked": [{"notice": notice} for notice in notices],
        "notice": "Synthetic audit scope",
    }
    dialogs = []
    monkeypatch.setattr(desktop_app, "get_audit_results", lambda *_args, **_kwargs: result)
    monkeypatch.setattr(window, "text_dialog", lambda *args: dialogs.append(args))

    window.load_results(tmp_path / "fixture")
    wait_until_idle(window)

    assert not errors
    assert any(
        caption.text() == "Uwagi o zakresie"
        for caption in window.results.findChildren(QLabel)
    )
    assert window.results.metrics[2].text() == "11"

    window.results.limitations.click()
    [(title, _target, body)] = dialogs
    assert title == "Zakres i ograniczenia"
    assert "Uwagi o zakresie" in body
    assert all(notice in body for notice in notices)
    assert ("Błędy modułów" in body) == failed
    if failed:
        assert "Audyt z błędami" in window.results.status.text()
        assert "Analiza celu" in body
    else:
        assert window.results.status.text() == "Analiza częściowa · ograniczony zakres kontroli"


@pytest.mark.parametrize(("provider", "case"), [
    *(("openai", case) for case in (
        "decline", "success", "transport_error", "echo_key", "bad_response",
        "zero_evidence", "changed_report", "unsupported_rule", "oversized_input",
        "budget_too_small", "budget_exhausted", "auth", "rate", "rejected", "timeout",
        "connection", "local_write",
    )),
    *(("gemini", case) for case in (
        "decline", "success", "transport_error", "redirect", "bad_receipt", "echo_key",
        "overrun", "budget_exhausted",
    )),
    *(("anthropic", case) for case in (
        "decline", "success", "transport_error", "redirect", "bad_receipt", "echo_key",
        "overrun", "truncated", "budget_exhausted",
    )),
])
def test_offline_report_explanation(desktop, tmp_path, monkeypatch, provider, case):
    import json
    import os
    import socket
    import sqlite3
    import time
    from pathlib import Path

    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtGui import QKeySequence
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import (
        QApplication,
        QDialogButtonBox,
        QLabel,
        QLineEdit,
        QPlainTextEdit,
        QPushButton,
    )

    from ai_threat_lab.ai_costs import AIConfig, CostLedger, money
    from ai_threat_lab.assessment import AssessmentFinding, AssessmentResult
    from ai_threat_lab.gui_api import run_audit
    from ai_threat_lab.http_client import HTTPTransportError
    from ai_threat_lab.scan_engine import ScanService
    from ai_threat_lab_desktop import report_explanation
    from ai_threat_lab_desktop.explanation_dialog import PersonalKeyEdit

    def unexpected_network(*_args, **_kwargs):
        pytest.fail("live network was attempted")

    monkeypatch.setattr(socket, "socket", unexpected_network)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected_network)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    settings = tmp_path / ".ai-threat-lab"
    settings.mkdir()
    gemini = provider == "gemini"
    claude = provider == "anthropic"
    host = {
        "openai": "api.openai.com", "gemini": "generativelanguage.googleapis.com",
        "anthropic": "api.anthropic.com",
    }[provider]
    model = report_explanation.MODELS[provider][0]
    path = {
        "openai": "/v1/responses", "gemini": f"/v1beta/models/{model}:generateContent",
        "anthropic": "/v1/messages",
    }[provider]
    endpoint = f"https://{host}{path}"
    config = {
        "schema_version": 1,
        "model": model,
        "input_usd_per_million": "2",
        "output_usd_per_million": "8",
        "daily_budget_usd": "1" if case != "budget_too_small" else "0.000000001",
        "max_input_bytes": 256 if case == "oversized_input" else 12000,
        "max_output_tokens": 600,
    }
    config_path = settings / report_explanation.SETTINGS_FILENAMES[provider]
    config_bytes = json.dumps(config).encode()
    config_path.write_bytes(config_bytes)
    ledger_path = settings / "report-explanation.sqlite"
    if case == "budget_exhausted":
        CostLedger(ledger_path).reserve(
            "seed", AIConfig.from_document(config), money("1"), time.time,
        )

    flag = "PRIVATE_FIXTURE"
    page = tmp_path / "fixture.html"
    page.write_text("<p>Local fixture.</p>", encoding="utf-8")
    rule = "unsupported_fixture_rule" if case == "unsupported_rule" else (
        "html_external_script_without_integrity"
    )
    finding = AssessmentFinding(
        rule, "candidate", f'HTML line 17: <script src="https://fixture.invalid/{flag}.js">',
        "Do not send this text or person@example.invalid.",
    )
    findings = () if case == "zero_evidence" else (finding,)
    report_service = ScanService(lambda options: AssessmentResult(
        options.target, "html_document", "partial", findings, (f"Private notice {flag}",),
    ))
    run_dir = tmp_path / "saved-audit"
    run_audit(page, output_dir=run_dir, service=report_service)
    if findings:
        assert flag in (run_dir / "report.json").read_text(encoding="utf-8")
    window, errors = desktop
    window.load_results(run_dir)
    wait_until_idle(window)
    assert not errors
    if case == "changed_report":
        (run_dir / "report.json").write_text("{}", encoding="utf-8")

    keys = {
        "openai": "sk-fake-local-test-placeholder",
        "gemini": "AIza-fixture-key-no-live-network",
        "anthropic": "sk-ant-api-fixture-key-no-live-network",
    }[provider]
    # An existing environment value must neither be sent nor changed by this flow.
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-env-key")
    monkeypatch.setenv("GEMINI_API_KEY", "gemini-fixture-env")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anthropic-fixture-env")
    requests = []
    previews = []
    monkeypatch.setattr(QApplication, "clipboard", unexpected_network)
    replies = []
    failure_dialogs = []

    class Response:
        status = 200

        def __init__(self, body, status=200):
            self.body = body
            self.status = status

        def document(self):
            return self.body

    class FakeHTTPS:
        def __init__(self, hosts, *, max_requests):
            assert hosts == {host} and max_requests == 1

        def request(self, url, *, method, headers, body):
            requests.append((url, method, headers, body))
            if case == "transport_error":
                raise RuntimeError(keys)
            statuses = {"redirect": 302, "auth": 403, "rate": 429, "rejected": 404}
            if case in statuses:
                return Response({"error": {"message": keys}}, status=statuses[case])
            if case == "timeout":
                raise TimeoutError(keys)
            if case == "connection":
                raise HTTPTransportError(keys, kind="connection", attempted=False)
            sent = json.loads(body)
            if gemini:
                evidence = sent["contents"][0]["parts"][0]["text"]
            elif claude:
                evidence = sent["messages"][0]["content"]
            else:
                evidence = sent["input"]
            [row] = json.loads(evidence)["findings"]
            answer = {
                "summary": keys if case == "echo_key" else "Sprawdź integralność skryptu.",
                "observations": [{
                    "evidence_id": "invalid" if case == "bad_response" else row["evidence_id"],
                    "explanation": "Sugestia do sprawdzenia.",
                    "what_to_review": "Źródło zasobu.",
                    "suggested_remediation": "Zweryfikuj zależność.",
                }],
                "uncertainty": "Nie oceniono zachowania w przeglądarce.",
            }
            if gemini:
                outputs = 610 if case == "overrun" else 100
                return Response({
                    "candidates": [{
                        "finishReason": "STOP",
                        "content": {"parts": [{"text": json.dumps(answer)}]},
                    }],
                    "usageMetadata": {
                        "promptTokenCount": 100, "candidatesTokenCount": outputs,
                        "cachedContentTokenCount": 20, "thoughtsTokenCount": 20,
                        "totalTokenCount": 1 if case == "bad_receipt" else 120 + outputs,
                    },
                })
            if claude:
                return Response({
                    "type": "message", "role": "assistant",
                    "stop_reason": "max_tokens" if case == "truncated" else "end_turn",
                    "content": [{"type": "text", "text": json.dumps(answer)}],
                    "usage": {
                        "input_tokens": 100,
                        "output_tokens": 630 if case == "overrun" else 120,
                        "cache_read_input_tokens": 20,
                        "cache_creation_input_tokens": 20 if case == "bad_receipt" else 0,
                        "output_tokens_details": {"thinking_tokens": 20},
                        "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
                    },
                })
            return Response({
                "status": "completed",
                "usage": {"input_tokens": 100, "output_tokens": 100},
                "output": [{
                    "type": "message",
                    "content": [{"type": "output_text", "text": json.dumps(answer)}],
                }],
            })

    monkeypatch.setattr(report_explanation, "PublicHTTPS", FakeHTTPS)
    monkeypatch.setattr(window, "text_dialog", lambda *args: replies.append(args))
    if case == "local_write":
        def fail_write(*_args, **_kwargs):
            raise OSError(keys)
        monkeypatch.setattr(CostLedger, "complete", fail_write)

    original_set_text = PersonalKeyEdit.setText
    cleared = []

    def observe_clearing(field, text):
        original_set_text(field, text)
        if not text:
            cleared.append(True)

    monkeypatch.setattr(PersonalKeyEdit, "setText", observe_clearing)

    pasted = []
    forwarded = []
    original_key_press = QLineEdit.keyPressEvent

    def fake_paste(field):
        pasted.append(True)
        field.insert(keys)

    def observe_key_press(field, event):
        if any(event.matches(getattr(QKeySequence.StandardKey, name))
               for name in ("Copy", "Cut", "Paste")):
            forwarded.append(event.key())
            return
        original_key_press(field, event)

    monkeypatch.setattr(PersonalKeyEdit, "paste", fake_paste)
    monkeypatch.setattr(QLineEdit, "keyPressEvent", observe_key_press)
    consent_errors = []

    def respond_to_consent():
        modal = QApplication.activeModalWidget()
        if modal is None or not modal.windowTitle().startswith("Wyjaśnij raport przez "):
            return
        timer.stop()
        try:
            key_edit = modal.findChild(QLineEdit)
            preview = modal.findChild(QPlainTextEdit)
            buttons = modal.findChild(QDialogButtonBox)
            previews.append(preview.toPlainText().encode("utf-8"))
            assert key_edit.echoMode() == QLineEdit.EchoMode.Password
            assert not pasted and not key_edit.text()
            assert not requests
            assert any(endpoint in label.text() for label in modal.findChildren(QLabel))
            if provider != "openai":
                send = next(b for b in buttons.buttons() if b.text() == "Wyślij jedno żądanie")
                key_edit.setText("sk-foreign-fixture-placeholder")
                assert not send.isEnabled()
                key_edit.clear()
            if case == "decline":
                QTest.keyClick(key_edit, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                assert key_edit.text() == keys
                key_edit.clear()
                QTest.keyClick(key_edit, Qt.Key.Key_Insert, Qt.KeyboardModifier.ShiftModifier)
                assert key_edit.text() == keys
                key_edit.clear()
                paste_button = next(
                    button for button in modal.findChildren(QPushButton)
                    if button.text() == "Wklej klucz"
                )
                paste_button.click()
                assert key_edit.text() == keys
                assert pasted == [True, True, True]
                key_edit.selectAll()
                QTest.keyClick(key_edit, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
                QTest.keyClick(key_edit, Qt.Key.Key_X, Qt.KeyboardModifier.ControlModifier)
                assert key_edit.text() == keys and not forwarded
                assert not key_edit.acceptDrops()
            else:
                key_edit.setText(keys)
            cancel = next(button for button in buttons.buttons() if button.text() == "Anuluj")
            send = next(button for button in buttons.buttons() if button is not cancel)
            assert cancel.isDefault()
            if case == "decline":
                QTest.keyClick(cancel, Qt.Key.Key_Return)
            else:
                send.click()
        except Exception as exc:
            consent_errors.append(exc)
        finally:
            if modal.isVisible():
                modal.reject()


    def inspect_failure():
        modal = QApplication.activeModalWidget()
        if modal is None or modal.windowTitle() != "Nie uzyskano wyjaśnienia":
            return
        failure_timer.stop()
        try:
            details = modal.findChild(QLabel, "explanationDiagnosticDetails")
            more = next(
                b for b in modal.findChildren(QPushButton) if b.text() == "Więcej informacji"
            )
            assert details.isHidden()
            more.click()
            assert details.isVisible() and more.text() == "Mniej informacji"
            data = details.text()
            assert keys not in data and flag not in data and str(run_dir) not in data
            assert "fixture.invalid" not in data
            assert "Etap ·" in data and "Rozpoznanie ·" in data and "Co zrobić ·" in data
            assert "Traceback" not in data
            more.click()
            assert details.isHidden()
            if case in {"zero_evidence", "changed_report", "unsupported_rule", "oversized_input",
                        "budget_too_small"}:
                errors.append(data)
            else:
                failure_dialogs.append(data)
        except Exception as exc:
            consent_errors.append(exc)
        finally:
            modal.accept()

    failure_timer = QTimer(window)
    failure_timer.timeout.connect(inspect_failure)
    failure_timer.start(20)

    timer = QTimer(window)
    timer.timeout.connect(respond_to_consent)
    timer.start(20)
    window.results.explain.click()
    try:
        wait_until_idle(window)
        QApplication.processEvents()
    finally:
        timer.stop()
        failure_timer.stop()
    assert not consent_errors
    assert os.environ["OPENAI_API_KEY"] == "fixture-env-key"
    assert os.environ["GEMINI_API_KEY"] == "gemini-fixture-env"
    assert os.environ["ANTHROPIC_API_KEY"] == "anthropic-fixture-env"
    assert config_path.read_bytes() == config_bytes and keys.encode() not in config_bytes

    rejected = {
        "zero_evidence", "changed_report", "unsupported_rule", "oversized_input",
        "budget_too_small",
    }
    if case in rejected:
        [message] = errors
        assert "Nie wysłano żądania" in message and "Ta próba nie utworzyła" in message
        assert "HTTP ·" not in message
        assert not previews
    else:
        assert not errors
        assert cleared == [True]
    assert all(keys not in str(error) for error in errors)
    assert all(keys not in str(item) for item in failure_dialogs + replies)
    if case in rejected | {"decline", "budget_exhausted"}:
        assert not requests
        assert not replies
        assert ledger_path.exists() == (case == "budget_exhausted")
        if case == "budget_exhausted":
            [message] = failure_dialogs
            assert "Lokalny budżet" in message and "Nie wysłano żądania" in message
            assert "HTTP ·" not in message and "Ta próba nie utworzyła" in message
        return

    [(url, method, headers, payload)] = requests
    assert (url, method) == (endpoint, "POST") and keys not in url
    expected_header = {
        "openai": {"Authorization": f"Bearer {keys}"},
        "gemini": {"x-goog-api-key": keys},
        "anthropic": {"x-api-key": keys, "anthropic-version": "2026-10-21"},
    }[provider]
    assert headers == {**expected_header, "Content-Type": "application/json"}
    assert previews == [payload]
    assert flag.encode() not in payload
    assert b"fixture.invalid" not in payload
    assert b"person@example.invalid" not in payload
    assert keys.encode() not in payload
    assert str(run_dir).encode() not in payload
    request = json.loads(payload)
    assert request["tools"] == []
    if gemini:
        generation = request["generationConfig"]
        assert generation["maxOutputTokens"] == 600 and generation["candidateCount"] == 1
        assert generation["thinkingConfig"] == {
            "thinkingLevel": "MINIMAL", "includeThoughts": False,
        }
        assert "cachedContent" not in request and "toolConfig" not in request
        evidence = request["contents"][0]["parts"][0]["text"]
    elif claude:
        assert request["max_tokens"] == 600 and request["service_tier"] == "standard_only"
        assert request["thinking"] == {"type": "disabled"}
        assert request["output_config"]["format"]["type"] == "json_schema"
        assert "cache_control" not in request
        evidence = request["messages"][0]["content"]
    else:
        assert request["store"] is False and request["max_output_tokens"] == 600
        evidence = request["input"]
    [row] = json.loads(evidence)["findings"]
    assert row["check"] == "html_external_script_without_integrity"
    assert row["evidence"] == "priority=P3; count=1"
    assert ledger_path.exists()
    assert keys.encode() not in ledger_path.read_bytes()
    if provider != "openai":
        with sqlite3.connect(ledger_path) as ledger:
            [(inputs, outputs, cached_response)] = ledger.execute(
                "SELECT input_tokens, output_tokens, response FROM calls"
            )
        assert cached_response is None
        if case in {"success", "overrun", "truncated"}:
            assert inputs == (120 if claude else 100)
            assert outputs == (630 if case == "overrun" else 120)
        elif case in {"redirect", "transport_error", "bad_receipt"}:
            assert inputs is None and outputs is None
    if case == "success":
        assert len(replies) == 1
        assert "Sprawdź integralność skryptu." in replies[0][2]
        assert not failure_dialogs
    else:
        assert not replies
        [message] = failure_dialogs
        assert f"Model · {model}" in message
        confirmed = {
            "auth": (403, "uwierzytelnieniem"), "rate": (429, "ograniczenie użycia"),
            "rejected": (404, "odrzucił żądanie"), "redirect": (302, "przekierowanie"),
        }
        if case in confirmed:
            code, diagnosis = confirmed[case]
            assert f"HTTP · {code}" in message and diagnosis in message
            assert "Otrzymano odpowiedź HTTP" in message
            assert "pozostała nierozliczona" in message
        elif case in {"timeout", "transport_error", "connection"}:
            expected = {
                "timeout": "Przekroczono czas",
                "transport_error": "przyczyna błędu pozostaje nieustalona",
                "connection": "problem z połączeniem",
            }
            assert expected[case].lower() in message.lower() and "HTTP ·" not in message
            outcome = "Nie wysłano żądania" if case == "connection" else "Wynik u dostawcy"
            assert outcome in message and "pozostała nierozliczona" in message
        else:
            assert "HTTP · 200" in message
            if case == "local_write":
                assert "Zapis wykorzystania" in message and "Rejestr ·" not in message
            elif case == "overrun":
                assert "zaplanowany limit tokenów" in message
            elif case == "bad_receipt":
                assert "pozostała nierozliczona" in message
            else:
                assert "Nie udało się zweryfikować" in message


@pytest.mark.parametrize("case", ["save", "cancel", "existing", "race", "ineligible"])
def test_report_explanation_first_run(desktop, tmp_path, monkeypatch, case):
    import json
    import socket
    from pathlib import Path

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import (
        QApplication,
        QComboBox,
        QDialogButtonBox,
        QLineEdit,
        QPlainTextEdit,
    )

    from ai_threat_lab.gui_api import run_audit
    from ai_threat_lab_desktop import report_explanation

    attempts = []

    def blocked(*_args, **_kwargs):
        attempts.append("network")
        raise AssertionError("First-run setup cannot use the network")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(report_explanation, "PublicHTTPS", blocked)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path = tmp_path / ".ai-threat-lab" / "report-explanation.json"
    original = b"{invalid"
    if case == "existing":
        path.parent.mkdir()
        path.write_bytes(original)

    html = tmp_path / "sample.html"
    sample = (
        '<form action="https://example.invalid/demo" method="get">'
        '<input type="password" name="sample"></form>'
    )
    html.write_text("<p>Example</p>" if case == "ineligible" else sample, encoding="utf-8")
    run = tmp_path / "run"
    run_audit(html, output_dir=run)
    window, errors = desktop
    monkeypatch.setattr(window, "show_explanation_error", errors.append)
    window.load_results(run)
    wait_until_idle(window)
    assert not errors

    stages = []
    failures = []

    def handle_dialog():
        modal = QApplication.activeModalWidget()
        if modal is None:
            return
        try:
            buttons = modal.findChild(QDialogButtonBox)
            cancel = next(
                b for b in buttons.buttons()
                if buttons.buttonRole(b) == QDialogButtonBox.ButtonRole.RejectRole
            )
            assert cancel.isDefault()
            assert not attempts
            if modal.windowTitle() == "Pierwsza konfiguracja wyjaśnień":
                stages.append("setup")
                fields = {
                    field.objectName(): field for field in modal.findChildren(QLineEdit)
                    if field.objectName() in {
                        "input_usd_per_million", "output_usd_per_million", "daily_budget_usd",
                    }
                }
                assert len(fields) == 3 and all(not field.text() for field in fields.values())
                assert modal.findChild(QPlainTextEdit) is None
                save = next(b for b in buttons.buttons() if b is not cancel)
                provider = modal.findChild(QComboBox, "explanationProvider")
                model = modal.findChild(QComboBox, "explanationModel")
                assert provider.currentData() is None and model.currentData() is None
                provider.setCurrentIndex(provider.findData("openai"))
                assert model.currentData() is None
                save.click()
                assert modal.isVisible() and not path.exists()
                model.setCurrentIndex(model.findData(report_explanation.MODEL))
                if case == "cancel":
                    cancel.click()
                    return
                for field in fields.values():
                    field.setText("1,25")
                if case == "save":
                    fields["output_usd_per_million"].setText("-1")
                    save.click()
                    assert modal.isVisible() and not path.exists()
                    fields["output_usd_per_million"].setText("1,25")
                if case == "race":
                    path.parent.mkdir()
                    path.write_bytes(original)
                save.click()
                if case == "race":
                    assert modal.isVisible() and path.read_bytes() == original
                    cancel.click()
                else:
                    assert not modal.isVisible()
                    assert json.loads(path.read_text(encoding="utf-8")) == {
                        "schema_version": 1,
                        "model": report_explanation.MODEL,
                        "input_usd_per_million": "1.25",
                        "output_usd_per_million": "1.25",
                        "daily_budget_usd": "1.25",
                        "max_input_bytes": 12000,
                        "max_output_tokens": 600,
                        "max_calls_per_day": 1,
                        "cache_ttl_seconds": 0,
                        "namespace": "default",
                    }
            else:
                assert modal.windowTitle() == "Wyjaśnij raport przez OpenAI"
                stages.append("consent")
                key = modal.findChild(QLineEdit)
                assert not key.text() and key.echoMode() == QLineEdit.EchoMode.Password
                preview = modal.findChild(QPlainTextEdit).toPlainText()
                assert "html_password_form_get" in preview and "example.invalid" not in preview
                cancel.click()
        except Exception as exc:
            failures.append(exc)
            modal.reject()

    timer = QTimer(window)
    timer.timeout.connect(handle_dialog)
    timer.start(20)
    try:
        window.results.explain.click()
        wait_until_idle(window)
    finally:
        timer.stop()
    assert not failures and not attempts
    assert not path.with_suffix(".sqlite").exists()
    if case == "save":
        assert stages == ["setup", "consent"] and not errors
    elif case in {"cancel", "race"}:
        assert stages == ["setup"] and not errors
    else:
        assert not stages and len(errors) == 1
    if case in {"existing", "race"}:
        assert path.read_bytes() == original
    if case in {"cancel", "ineligible"}:
        assert not path.parent.exists()


def test_static_explanation_example_is_local_only(desktop, tmp_path, monkeypatch):
    from pathlib import Path

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QLineEdit, QPlainTextEdit

    window, errors = desktop
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    observed = []

    def inspect():
        modal = QApplication.activeModalWidget()
        if modal is None:
            return
        timer.stop()
        observed.append((
            modal.windowTitle(),
            modal.findChild(QPlainTextEdit).toPlainText(),
            modal.findChild(QLineEdit),
        ))
        modal.reject()

    timer = QTimer(window)
    timer.timeout.connect(inspect)
    timer.start(20)
    window.audit.explanation_example.click()
    [(title, body, input_field)] = observed
    assert title == "Symulacja lokalna"
    assert "gotowy przykład wyświetlany offline" in body
    assert input_field is None and window.results.run_dir is None
    assert not (tmp_path / ".ai-threat-lab").exists()
    assert not errors


def test_explanation_provider_settings_edit_and_selection(desktop, tmp_path, monkeypatch):
    import json
    import socket
    from pathlib import Path

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import (
        QApplication,
        QComboBox,
        QDialogButtonBox,
        QLabel,
        QLineEdit,
    )

    from ai_threat_lab.gui_api import run_audit
    from ai_threat_lab.models import ValidationError
    from ai_threat_lab_desktop import report_explanation as explanation

    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    def blocked(*_args, **_kwargs):
        pytest.fail("Provider selection or settings attempted network")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(explanation, "PublicHTTPS", blocked)

    legacy = explanation.explanation_config_path()
    legacy.parent.mkdir()
    old = {
        "schema_version": 1,
        "model": explanation.MODEL,
        "input_usd_per_million": "2",
        "output_usd_per_million": "8",
        "daily_budget_usd": "1",
        "max_input_bytes": 12000,
        "max_output_tokens": 600,
        "namespace": "keep-this",
    }
    original = json.dumps(old).encode()
    legacy.write_bytes(original)
    alternative = explanation.explanation_config_path("gemini")
    window, errors = desktop

    def drive_modal(action, click):
        seen = []
        failures = []

        def drive():
            dlg = QApplication.activeModalWidget()
            if dlg is None:
                return
            timer.stop()
            seen.append(dlg.windowTitle())
            try:
                action(dlg)
            except Exception as exc:
                failures.append(exc)
            finally:
                if dlg.isVisible():
                    dlg.reject()

        timer = QTimer(window)
        timer.timeout.connect(drive)
        timer.start(20)
        try:
            click()
            wait_until_idle(window)
        finally:
            timer.stop()
        assert not failures and seen

    def edit(dlg, selected):
        assert dlg.windowTitle() == "Ustawienia wyjaśnień"
        provider = dlg.findChild(QComboBox, "explanationProvider")
        model = dlg.findChild(QComboBox, "explanationModel")
        assert provider.currentData() is None and model.currentData() is None
        provider.setCurrentIndex(provider.findData(selected))
        price = dlg.findChild(QLineEdit, "input_usd_per_million")
        if selected == "openai":
            assert model.currentData() == explanation.MODEL and price.text() == "2"
            model.setCurrentIndex(model.findData("gpt-5.4-mini"))
            assert price.text() == ""
        else:
            assert model.currentData() is None and price.text() == ""
            model.setCurrentIndex(model.findData(explanation.MODELS[selected][0]))
        for field in ("input_usd_per_million", "output_usd_per_million", "daily_budget_usd"):
            dlg.findChild(QLineEdit, field).setText("1.25")
        buttons = dlg.findChild(QDialogButtonBox)
        save = next(b for b in buttons.buttons() if b.text() == "Zapisz lokalnie")
        save.click()
        assert not dlg.isVisible()

    drive_modal(lambda dlg: edit(dlg, "gemini"), window.results.explanation_settings.click)
    assert legacy.read_bytes() == original
    assert json.loads(alternative.read_bytes())["model"] == explanation.MODELS["gemini"][0]
    _, old_snapshot = explanation.load_explanation_config("openai")
    drive_modal(lambda dlg: edit(dlg, "openai"), window.results.explanation_settings.click)
    edited, _ = explanation.load_explanation_config("openai")
    assert edited.model == "gpt-5.4-mini" and edited.namespace == "keep-this"
    with pytest.raises(ValidationError, match="Ustawienia zmieniły się"):
        explanation.save_explanation_config(edited, "openai", previous=old_snapshot)
    assert explanation.load_explanation_config("openai")[0] == edited

    html = tmp_path / "fixture.html"
    html.write_text(
        '<form action="https://private.example.invalid/demo" method="get">'
        '<input type="password" name="sample"></form>',
        encoding="utf-8",
    )
    run = tmp_path / "run"
    run_audit(html, output_dir=run)
    window.load_results(run)
    wait_until_idle(window)
    with pytest.raises(explanation.ExplanationProviderRequired):
        explanation.prepare_explanation(run)

    observed = []

    def pick_and_cancel():
        dlg = QApplication.activeModalWidget()
        if dlg is None:
            return
        try:
            title = dlg.windowTitle()
            if title == "Dostawca wyjaśnienia":
                combo = dlg.findChild(QComboBox)
                assert combo.currentText() == "Wybierz…"
                combo.setCurrentText(explanation.PROVIDERS["gemini"])
                observed.append("selection")
                dlg.accept()
            else:
                timer.stop()
                assert title == "Wyjaśnij raport przez Google Gemini Developer API"
                model = explanation.MODELS["gemini"][0]
                expected = explanation.provider_destination("gemini", model)
                assert any(expected in label.text() for label in dlg.findChildren(QLabel))
                observed.append("preview")
                dlg.reject()
        except Exception as exc:
            failures.append(exc)
            timer.stop()
            dlg.reject()

    failures = []
    timer = QTimer(window)
    timer.timeout.connect(pick_and_cancel)
    timer.start(20)
    try:
        window.results.explain.click()
        wait_until_idle(window)
    finally:
        timer.stop()
    assert not failures and not errors
    assert observed == ["selection", "preview"]
    assert not (legacy.parent / "report-explanation.sqlite").exists()


@pytest.mark.parametrize(("provider", "model"), [
    ("custom", "gpt-5.4-mini"),
    ("openai", "gemini-3.5-flash-lite"),
    ("gemini", "models/gemini-3.5-flash-lite"),
    ("gemini", "bad/../../test?key=synthetic"),
])
def test_report_explanation_rejects_unreviewed_destination(provider, model):
    from ai_threat_lab.models import ValidationError
    from ai_threat_lab_desktop.report_explanation import provider_destination

    with pytest.raises(ValidationError):
        provider_destination(provider, model)


def test_desktop_export_suggests_documents_and_recovers_after_denied_write(
    desktop, tmp_path, monkeypatch,
):
    from PySide6.QtCore import QStandardPaths
    from PySide6.QtWidgets import QFileDialog

    from ai_threat_lab.gui_api import run_audit
    from ai_threat_lab_desktop import app as desktop_app

    window, errors = desktop
    report = tmp_path / "Raport testowy"
    source = tmp_path / "synthetic.html"
    source.write_text("<p>Przykład lokalny</p>", encoding="utf-8")
    run_audit(source, output_dir=report)
    window.load_results(report)
    wait_until_idle(window)

    docs = tmp_path / "Documents"
    docs.mkdir()
    monkeypatch.setattr(QStandardPaths, "writableLocation", lambda _: str(docs))
    denied = tmp_path / "denied.pdf"
    exports = report / "exports"
    exports.mkdir(exist_ok=True)
    existing = exports / "existing.pdf"
    existing.write_bytes(b"previous file")
    output = tmp_path / "success.pdf"
    chosen = iter((denied, existing, output))
    starts = []

    def choose(_parent, _title, suggestion, *_args, **_kwargs):
        starts.append(suggestion)
        return str(next(chosen)), "PDF (*.pdf)"

    monkeypatch.setattr(QFileDialog, "getSaveFileName", choose)
    dialogs = []
    monkeypatch.setattr(window, "message_dialog", lambda *args: dialogs.append(args))
    original_export = desktop_app.export_audit_report

    def export(run_dir, destination, **kwargs):
        assert kwargs["overwrite_exports"] is False
        if destination == denied:
            raise PermissionError("PRIVATE_PATH_FIXTURE")
        return original_export(run_dir, destination, **kwargs)

    monkeypatch.setattr(desktop_app, "export_audit_report", export)
    for _ in range(3):
        window.results.export.click()
        wait_until_idle(window)
        assert window.results.run_dir == report
    assert starts == [str(docs / "Raport_Raport testowy.pdf")] * 3
    assert [dialog[0] for dialog in dialogs] == [
        "Brak uprawnień do zapisu", "Plik już istnieje", "Raport zapisany",
    ]
    assert "Dokumenty" in dialogs[0][1] and "PRIVATE_PATH_FIXTURE" not in dialogs[0][1]
    assert not denied.exists() and existing.read_bytes() == b"previous file"
    assert output.read_bytes().startswith(b"%PDF") and not errors
