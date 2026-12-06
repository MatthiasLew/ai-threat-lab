"""Opt-in OpenAI explanations for a small, verified local report projection."""

import ctypes
import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ai_threat_lab.ai_costs import AIConfig, CostLedger, OpenAIResponses, compact_evidence, money
from ai_threat_lab.ai_review import (
    TEXT_FORMAT,
    review_instructions,
    review_service,
    validate_review,
)
from ai_threat_lab.dependency_paths import linked
from ai_threat_lab.http_client import PublicHTTPS
from ai_threat_lab.local_history import load_saved_run
from ai_threat_lab.models import ValidationError
from ai_threat_lab.providers import ProviderError
from ai_threat_lab.report_io import read_regular, report_read_budget
from ai_threat_lab.scan_bundle import document

RULES = frozenset({
    "html_external_script_without_integrity",
    "html_mixed_active_content",
    "html_password_form_cross_origin",
    "html_password_form_get",
    "html_password_form_http",
})
MODEL = "gpt-4.1-mini-2025-04-14"
PRIORITIES = ("P1", "P2", "P3")
MAX_FINDINGS = 100


def require_local_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValidationError("Wybierz zapis na lokalnym dysku.")
    if os.name == "nt" and (
        not re.fullmatch(r"[A-Za-z]:", path.drive)
        or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3
    ):
        raise ValidationError("Wybierz zapis na lokalnym dysku.")
    if any(linked(entry) for entry in (path, *path.parents)):
        raise ValidationError("Ścieżka nie może zawierać dowiązań.")


def minimized_report(run_dir: Path) -> dict:
    require_local_path(run_dir)
    with report_read_budget(32 * 1024 * 1024):
        saved = load_saved_run(run_dir)
    if saved["kind"] != "scan":
        raise ValidationError("Wybierz zweryfikowany raport pojedynczego audytu.")
    if saved["failed_components"]:
        raise ValidationError("Raport zawiera błędy wykonania modułów.")
    rows = saved["report"]["findings"]
    if len(rows) > MAX_FINDINGS:
        raise ValidationError("Raport przekracza limit ustaleń dla wyjaśnienia.")
    counts = Counter()
    for row in rows:
        rule, priority = row["check"], row["triage_priority"]
        if rule not in RULES or priority not in PRIORITIES:
            raise ValidationError("Raport zawiera reguły poza zakresem wyjaśnienia.")
        counts[rule, priority] += 1
    if not counts:
        raise ValidationError("Raport nie zawiera ustaleń do wyjaśnienia.")
    return {
        "findings": [
            {
                "check": rule,
                "status": "candidate",
                "evidence": f"priority={priority}; count={count}",
                "recommendation": "Explain the rule and suggest defensive verification.",
                "evidence_id": hashlib.sha256(f"{rule}:{priority}".encode()).hexdigest(),
            }
            for (rule, priority), count in sorted(counts.items())
        ]
    }


@dataclass(frozen=True)
class PreparedExplanation:
    config: AIConfig
    ledger_path: Path
    prompt: str
    payload: bytes
    estimate: str

    def send(self, key: str) -> str:
        if not valid_key(key):
            raise ValidationError("Wpisz poprawny format klucza osobistego OpenAI.")
        require_local_path(self.ledger_path)
        evidence = json.loads(self.prompt)
        provider = OpenAIResponses(
            PublicHTTPS({"api.openai.com"}, max_requests=1),
            text_format=TEXT_FORMAT,
            api_key=key,
        )
        if provider.request_body(
            self.config.model, review_instructions("pl"), self.prompt,
            self.config.max_output_tokens,
        ) != self.payload:
            raise ValidationError("Podgląd żądania stracił ważność.")
        service, evidence = review_service(
            self.config, CostLedger(self.ledger_path), provider, evidence, language="pl",
        )
        result = service.explain(evidence)
        if "text" not in result or key in result["text"]:
            raise ProviderError("Wyjaśnienie nie przeszło walidacji.")
        expected = {row["evidence_id"] for row in evidence["findings"]}
        review = validate_review(result["text"], expected)
        observations = {row["evidence_id"]: row for row in review["observations"]}
        sections = [review["summary"]]
        for finding in evidence["findings"]:
            row = observations[finding["evidence_id"]]
            sections.append("\n".join((
                finding["check"], row["explanation"], row["what_to_review"],
                row["suggested_remediation"],
            )))
        sections.append(review["uncertainty"])
        explanation = "\n\n".join(sections)
        if key in explanation:
            raise ProviderError("Wyjaśnienie nie przeszło walidacji.")
        return explanation


def valid_key(key: str) -> bool:
    return bool(re.fullmatch(r"sk-[A-Za-z0-9_-]{16,253}", key))


def prepare_explanation(run_dir: Path) -> PreparedExplanation:
    evidence = minimized_report(run_dir)
    settings = Path.home() / ".ai-threat-lab"
    config_path = settings / "report-explanation.json"
    require_local_path(config_path)
    if not config_path.is_file():
        raise ValidationError("Brak lokalnej konfiguracji .ai-threat-lab/report-explanation.json.")
    raw = document(read_regular(config_path, 8192))
    required = {"daily_budget_usd", "max_input_bytes", "max_output_tokens"}
    if not required.issubset(raw):
        raise ValidationError("Konfiguracja musi określać budżet i limity wejścia oraz wyjścia.")
    config = AIConfig.from_document(raw)
    if config.model != MODEL or config.cache_ttl_seconds != 0:
        raise ValidationError(f"Wybierz model {MODEL} i wyłącz zapisywanie odpowiedzi w cache.")
    provider = OpenAIResponses(None, text_format=TEXT_FORMAT)
    service, evidence = review_service(config, None, provider, evidence, language="pl")
    prompt = compact_evidence(evidence, config.max_input_bytes)
    estimate = service.explain(evidence, dry_run=True)["reserved_usd"]
    if money(estimate) > money(config.daily_budget_usd):
        raise ValidationError("Szacowany koszt przekracza lokalny budżet dzienny.")
    payload = provider.request_body(
        config.model, service.instructions, prompt, config.max_output_tokens,
    )
    return PreparedExplanation(
        config, settings / "report-explanation.sqlite", prompt, payload, estimate,
    )
