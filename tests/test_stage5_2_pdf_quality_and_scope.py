"""Stage 5.2 acceptance test suite: PDF generator quality, Unicode fidelity,
not_checked parsing, partial audit credibility, and scan scope limits.
"""

from __future__ import annotations

from itertools import combinations
from pathlib import Path

import pytest

try:
    from PySide6.QtCore import QSize
    from PySide6.QtPdf import QPdfDocument

    HAS_PYSIDE6 = True
except ImportError:
    HAS_PYSIDE6 = False

from ai_threat_lab.assessment import AssessmentFinding, AssessmentResult
from ai_threat_lab.gui_api import create_audit_options, export_audit_report, run_audit
from ai_threat_lab.local_inventory import local_inventory
from ai_threat_lab.pdf_report import (
    extract_project_identity,
    generate_pdf_report,
    parse_not_checked_items,
)
from ai_threat_lab.pdf_writer import PAGE_HEIGHT, PAGE_WIDTH, PDFDocument, string_width
from ai_threat_lab.scan_engine import ScanService


def test_pdf_writer_unicode_special_chars_no_question_marks(tmp_path: Path) -> None:
    """Verify that Polish diacritics, dashes, typographic quotes, bullets, and symbols
    are properly encoded and do not become literal '?'."""
    doc = PDFDocument()
    doc.new_page()

    sample_text = "Zażółć gęślą jaźń — raport audytu – wersja „2.0” “final” • test & < > € …"
    doc.text(50, 750, sample_text, font="Helvetica", size=12)

    raw_pdf = doc.render()
    assert b"%PDF-1.4" in raw_pdf
    assert b"/ToUnicode" in raw_pdf
    assert b"/Differences" in raw_pdf

    # Ensure unmapped question mark fallback was not used
    assert b"?" not in raw_pdf

    if HAS_PYSIDE6:
        pdf_file = tmp_path / "unicode_test.pdf"
        pdf_file.write_bytes(raw_pdf)

        # Open with QtPdf to verify text extraction and ToUnicode CMap
        qdoc = QPdfDocument()
        load_status = qdoc.load(str(pdf_file))
        assert load_status == QPdfDocument.Error.None_

        page_text = qdoc.getAllText(0).text()

        assert "?" not in page_text
        assert "Zażółć" in page_text
        assert "gęślą" in page_text
        assert "jaźń" in page_text
        assert "—" in page_text  # em-dash
        assert "–" in page_text  # en-dash
        assert "•" in page_text  # bullet
        assert "„" in page_text  # Polish opening quote
        assert "”" in page_text  # Polish closing quote


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6 QtPdf required for raster page rendering")
def test_pdf_writer_page_rendering_to_image(tmp_path: Path) -> None:
    """Verify that the generated PDF pages can be visually rendered by QtPdf without error."""
    doc = PDFDocument()
    doc.new_page()
    doc.text(50, 800, "AI Threat Lab — Visual Acceptance Test", font="Helvetica-Bold", size=16)
    doc.text(50, 700, "Strona testowa z polskimi znakami: ĄĆĘŁŃÓŚŹŻ", font="Helvetica", size=10)
    doc.badge(
        50,
        670,
        "AUDYT CZĘŚCIOWY",
        bg_color=(0.95, 0.90, 0.80),
        text_color=(0.7, 0.4, 0.1),
    )

    raw_pdf = doc.render()

    pdf_file = tmp_path / "render_test.pdf"
    pdf_file.write_bytes(raw_pdf)

    qdoc = QPdfDocument()
    assert qdoc.load(str(pdf_file)) == QPdfDocument.Error.None_
    assert qdoc.pageCount() == 1

    # Render page to QImage
    image = qdoc.render(0, QSize(595, 842))
    assert not image.isNull()
    assert image.width() == 595
    assert image.height() == 842


def test_pdf_writer_long_words_wrapping_prevents_overflow() -> None:
    """Verify that very long unbroken strings (e.g. paths, URLs) are wrapped cleanly."""
    doc = PDFDocument()
    long_path = (
        "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys\\some\\very\\deep\\nested\\directory\\"
        "structure\\with\\an_extremely_long_filename_that_should_not_overflow_margins.py"
    )
    max_w = 200.0
    lines = doc.wrap_text(long_path, max_width=max_w, font="Helvetica", size=9)

    assert len(lines) > 1
    for line in lines:
        assert string_width(line, "Helvetica", 9) <= max_w + 10.0  # within margin tolerance


def test_extract_project_identity_resolution() -> None:
    """Verify that extract_project_identity resolves target from various report shapes."""
    # From explicit project_name override
    assert extract_project_identity({}, project_name="Labrys") == ("Labrys", "Labrys")

    # From target path in assessments
    report_with_assessments = {
        "assessments": [{"target": "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys"}]
    }
    assert extract_project_identity(report_with_assessments) == (
        "Labrys",
        "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys",
    )

    # From Unix path in scope
    report_with_scope = {"manifest": {"scope": {"target": "/home/user/projects/SecureGateway"}}}
    assert extract_project_identity(report_with_scope) == (
        "SecureGateway",
        "/home/user/projects/SecureGateway",
    )

    # Fallback default
    assert extract_project_identity({}) == ("Projekt", "Nieznana lokalizacja")


def test_parse_not_checked_items_removes_raw_dicts() -> None:
    """Verify raw dict representations like {'source': ...} are parsed into human categories."""
    raw_not_checked = [
        {
            "source": "local_inventory",
            "target": "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys",
            "notice": (
                "Inventory traversal stopped at the file/directory limit "
                "(100 files / 1000 directories). Scope is incomplete."
            ),
        },
        {
            "source": "dependencies",
            "target": "dependencies",
            "notice": "OSV lockfile scanner is not configured for this project target.",
        },
        {
            "source": "inventory",
            "target": "Labrys/.ai/tmp/huge_file.dat",
            "notice": "File skipped because it exceeds 2 MiB limit.",
        },
        {
            "source": "inventory",
            "target": "Labrys/.venv",
            "notice": "Directory excluded from audit scope.",
        },
        {
            "source": "python_ast",
            "target": "Labrys/invalid.py",
            "notice": "SyntaxError in source file prevented AST inspection.",
        },
        # String representation fallback
        "Legacy unstructured warning string",
    ]

    cards = parse_not_checked_items(raw_not_checked, language="pl")
    assert len(cards) >= 4

    # Verify formatting strings do not have raw python dict syntax: "{'source':"
    for card in cards:
        assert "{'source':" not in card["description"]
        assert "{'target':" not in card["description"]
        assert card["title"]
        assert card["badge"]


def test_partial_audit_with_zero_findings_warning_in_pdf(tmp_path: Path) -> None:
    """Verify that when status is partial and findings are 0, the PDF clearly warns
    that zero findings applies strictly to inspected scope."""
    mock_report = {
        "status": "partial",
        "findings": [],
        "assessments": [
            {
                "analyzer": "local_security_audit",
                "status": "partial",
                "target": "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys",
                "findings": [],
            }
        ],
        "not_checked": [
            {
                "source": "local_inventory",
                "target": "C:\\Users\\Praca\\fork\\MatthiasLew\\Labrys",
                "notice": (
                    "Inventory traversal stopped at the file/directory limit "
                    "(100 files / 1000 directories). Scope is incomplete."
                ),
            }
        ],
        "inventory": {
            "total_files": 100,
            "total_directories": 45,
            "traversal_stopped_at_limit": True,
        },
    }

    pdf_bytes_pl = generate_pdf_report(mock_report, lang="pl", project_name="Labrys")
    assert b"%PDF-1.4" in pdf_bytes_pl
    assert b"Labrys" in pdf_bytes_pl
    assert b"LIMIT" in pdf_bytes_pl
    assert b"{'source':" not in pdf_bytes_pl

    if HAS_PYSIDE6:
        pdf_file = tmp_path / "partial_labrys.pdf"
        pdf_file.write_bytes(pdf_bytes_pl)

        qdoc = QPdfDocument()
        assert qdoc.load(str(pdf_file)) == QPdfDocument.Error.None_

        full_text = ""
        for i in range(qdoc.pageCount()):
            full_text += qdoc.getAllText(i).text() + "\n"

        assert "Labrys" in full_text
        assert "CZĘŚCIOWY" in full_text
        assert "LIMIT" in full_text
        assert "wyłącznie zbadanego fragmentu kodu" in full_text
        assert "nie stanowi gwarancji bezpieczeństwa" in " ".join(full_text.split())
        assert "{'source':" not in full_text


def test_full_clean_audit_displays_clean_status(tmp_path: Path) -> None:
    """Verify that a genuine full clean audit displays standard passed status."""
    mock_report = {
        "status": "completed",
        "findings": [],
        "assessments": [
            {
                "analyzer": "local_security_audit",
                "status": "completed",
                "target": "CleanProject",
                "findings": [],
            }
        ],
        "not_checked": [],
        "inventory": {
            "total_files": 12,
            "total_directories": 2,
            "traversal_stopped_at_limit": False,
        },
    }

    pdf_bytes_pl = generate_pdf_report(mock_report, lang="pl", project_name="CleanProject")
    assert b"%PDF-1.4" in pdf_bytes_pl
    assert b"CleanProject" in pdf_bytes_pl
    assert b"W NORMIE" in pdf_bytes_pl

    if HAS_PYSIDE6:
        pdf_file = tmp_path / "clean_project.pdf"
        pdf_file.write_bytes(pdf_bytes_pl)

        qdoc = QPdfDocument()
        assert qdoc.load(str(pdf_file)) == QPdfDocument.Error.None_

        full_text = qdoc.getAllText(0).text()
        assert "CleanProject" in full_text
        assert "nie wykryto znanych wzorców podatności" in full_text
        assert "W NORMIE" in full_text


def test_local_inventory_excludes_temporary_and_cache_dirs(tmp_path: Path) -> None:
    """Verify that local_inventory skips .ai, tmp, temp, .venv, etc."""
    project_dir = tmp_path / "MyProject"
    project_dir.mkdir()

    # Valid files
    (project_dir / "main.py").write_text("print('hello')", encoding="utf-8")
    (project_dir / "config.yaml").write_text("env: test", encoding="utf-8")

    # Excluded directories
    for ex_dir in [".ai", "tmp", "temp", ".venv", ".cache", "build"]:
        d = project_dir / ex_dir
        d.mkdir()
        (d / "ignored.py").write_text("print('ignored')", encoding="utf-8")

    result = local_inventory(str(project_dir))

    # Verify excluded directories are recorded in not_checked
    ex_notices = [n for n in result.not_checked if "Excluded" in str(n)]
    assert len(ex_notices) >= 1
    assert any("temporary/cache/environment directories" in str(n) for n in ex_notices)


def test_local_inventory_multi_technology_secret_detection(tmp_path: Path) -> None:
    """Verify that multi-technology projects (Go, Rust, Shell, Java) are scanned for secrets."""
    repo = tmp_path / "MultiTechRepo"
    repo.mkdir()

    # Go file with AWS access key
    go_file = repo / "main.go"
    go_file.write_text('package main\nconst token = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

    # Rust file with GitHub token
    rs_file = repo / "lib.rs"
    rs_file.write_text(
        'let secret = "ghp_123456789012345678901234567890123456";\n', encoding="utf-8"
    )

    # Shell script with private key
    sh_file = repo / "deploy.sh"
    sh_file.write_text(
        'export SECRET="-----BEGIN RSA PRIVATE KEY-----\\nfake\\n-----END RSA PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    result = local_inventory(str(repo))

    findings = result.findings
    finding_evidences = [f.evidence for f in findings]
    assert any("deploy.sh" in e and "credential pattern" in e for e in finding_evidences)
    assert any("lib.rs" in e and "credential pattern" in e for e in finding_evidences)
    assert any("main.go" in e and "credential pattern" in e for e in finding_evidences)


@pytest.mark.skipif(not HAS_PYSIDE6, reason="PySide6 QtPdf required to measure page layout")
def test_saved_pdf_long_url_and_polish_text_stay_in_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    url = "https://example.invalid/" + "W" * 240 + "-KONIEC-URL"
    phrase = "Zażółć gęślą jaźń. To syntetyczny opis obserwacji."
    prose = (phrase + " ") * 110 + "KONIEC-OPISU"
    findings = (
        AssessmentFinding(
            "html_external_script_without_integrity", "candidate",
            f'HTML line 17: <script src="{url}"></script>', prose,
        ),
        AssessmentFinding("fixture_note", "candidate", "Druga obserwacja.", "KONIEC-USTALEN"),
    )

    def unexpected_network(*args, **kwargs):
        pytest.fail("Synthetic PDF fixture must stay offline")

    monkeypatch.setattr("socket.create_connection", unexpected_network)
    monkeypatch.setattr("socket.socket.connect", unexpected_network)
    opts = create_audit_options(
        url, network=True, allowed_hosts=("example.invalid",), language="pl"
    )
    saved = tmp_path / "saved"
    run_audit(
        opts,
        output_dir=saved,
        language="pl",
        service=ScanService(lambda _: AssessmentResult(
            url, "website", "partial", findings, ("Przykładowe ograniczenie.",),
        )),
    )
    out = tmp_path / "layout.pdf"
    export_audit_report(saved, out, format="pdf", language="pl")

    qdoc = QPdfDocument()
    assert qdoc.load(str(out)) == QPdfDocument.Error.None_
    pages = [qdoc.getAllText(index) for index in range(qdoc.pageCount())]
    assert len(pages) >= 3
    assert sum("Zażółć" in page.text() for page in pages) >= 2
    text = "\n".join(page.text() for page in pages)
    assert " ".join(text.split()).count(phrase) == 110
    assert "KONIEC-OPISU" in text
    assert "KONIEC-USTALEN" in text
    assert url in "".join(text.split())
    for index, page in enumerate(pages, 1):
        bounds = [polygon.boundingRect() for polygon in page.bounds()]
        outside = [
            (rect.left(), rect.top(), rect.right(), rect.bottom())
            for rect in bounds
            if rect.left() < 44 or rect.top() < 17
            or rect.right() > PAGE_WIDTH - 44 or rect.bottom() > PAGE_HEIGHT - 17
        ]
        assert not outside, (index, outside)
        overlaps = [
            (first, second)
            for first, second in combinations(bounds, 2)
            if (shared := first.intersected(second)).width() > 2 and shared.height() > 2
        ]
        assert not overlaps, (index, overlaps)


@pytest.fixture
def positioned_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[int, float, float, str, str, float]]:
    lines = []
    draw_text = PDFDocument.text

    def record(doc, x, y, value, font="Helvetica", size=10.0, color=(0.0, 0.0, 0.0)):
        lines.append((doc.current_page.page_number, x, y, value, font, size))
        draw_text(doc, x, y, value, font=font, size=size, color=color)

    monkeypatch.setattr(PDFDocument, "text", record)
    return lines


def test_pdf_scope_keeps_full_local_path_across_pages(positioned_lines) -> None:
    target = "/synthetic/" + ("dlugi-katalog-" * 3 + "/") * 155 + "KONIEC-SCIEZKI"
    scope = {"target": target, "target_kind": "local_project"}
    raw = generate_pdf_report(
        {"status": "completed", "findings": []}, language="pl", scope=scope,
    )

    assert raw.startswith(b"%PDF-1.4")
    cover_path, = [item for item in positioned_lines if item[3].startswith("Lokalizacja: ")]
    assert cover_path[0] == 1
    assert cover_path[3].endswith("…")
    assert target.startswith(cover_path[3].removeprefix("Lokalizacja: ").removesuffix("…"))
    scope_start, = [
        index for index, line in enumerate(positioned_lines)
        if line[3] == "Adres celu:" and line[0] > 1
    ]
    scope_lines = []
    for line in positioned_lines[scope_start + 1:]:
        _, x, y, value, font, size = line
        if x != 195:
            break
        scope_lines.append(line)
        assert 45 <= y <= PAGE_HEIGHT - 45
        assert x + string_width(value, font, size) <= PAGE_WIDTH - 45
        if value.endswith("KONIEC-SCIEZKI"):
            break

    assert "".join(line[3] for line in scope_lines) == target
    assert len({line[0] for line in scope_lines}) >= 2
    for previous, following in zip(scope_lines, scope_lines[1:], strict=False):
        if previous[0] == following[0]:
            assert previous[2] - following[2] == pytest.approx(12)
        else:
            assert following[0] == previous[0] + 1
            assert following[2] == pytest.approx(PAGE_HEIGHT - 45)


@pytest.mark.parametrize("length", [0, 130, 1024], ids=["fallback", "wrap", "truncate"])
def test_pdf_website_preview_keeps_report_evidence(positioned_lines, length: int) -> None:
    url = "https://example.invalid/" + "W" * length + "-KONIEC-ADRESU"
    evidence = (
        f'HTML line 17: <script src="{url}"></script>'
        if length
        else f"HTML line 17: {url}"
    )
    report = {
        "target": "https://example.invalid/",
        "status": "partial",
        "findings": [{
            "check": "html_external_script_without_integrity",
            "status": "candidate",
            "evidence": evidence,
            "recommendation": "Zalecenie po przykładzie.",
        }],
    }

    generate_pdf_report(report, language="pl")

    preview = [line for line in positioned_lines if line[1] == 110 and line[4] == "Courier-Bold"]
    preview_text = "".join(line[3].replace(" ", "") for line in preview)
    assert len({line[0] for line in preview}) == 1
    if not length:
        assert len(preview) == 1
        assert 'src="..."' in preview_text
    elif length == 130:
        assert 1 < len(preview) < 6
        assert url in preview_text
    else:
        assert len(preview) == 6
        assert preview[-1][3] == "…"
    assert all(
        first[2] - second[2] == pytest.approx(12)
        for first, second in zip(preview, preview[1:], strict=False)
    )
    evidence = "".join(line[3].replace(" ", "") for line in positioned_lines
                       if line[4] == "Helvetica")
    assert url in evidence
