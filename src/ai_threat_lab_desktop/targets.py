"""Adapt the desktop target selector to the existing audit routing."""

import re
from dataclasses import dataclass
from pathlib import Path

from ai_threat_lab.assessment import identify_target
from ai_threat_lab.dependency_paths import linked
from ai_threat_lab.gui_api import plan_audit
from ai_threat_lab.models import ValidationError
from ai_threat_lab.path_utils import clean_user_path


class AuditFieldError(ValidationError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class TargetType:
    title: str
    placeholder: str
    picker: str = ""
    filter: str = "Wszystkie pliki (*)"
    expected: frozenset[str] = frozenset()
    hint: str = ""


TARGET_TYPES = {
    "project": TargetType("Lokalny katalog projektu", "Wklej ścieżkę do folderu", "folder"),
    "file": TargetType("Pojedynczy plik", "Wklej ścieżkę do pliku", "file"),
    "github": TargetType(
        "Zdalne repozytorium GitHub", "właściciel/repozytorium lub pełny adres HTTPS",
        expected=frozenset({"github_repository"}),
    ),
    "website": TargetType(
        "Strona internetowa / HTTPS", "https://example.org",
        expected=frozenset({"website"}),
    ),
    "domain": TargetType(
        "Domena pocztowa", "example.org",
        expected=frozenset({"mail_domain"}),
        hint="Kontrole SPF i DMARC. Podaj selektor, aby sprawdzić również DKIM.",
    ),
    "email": TargetType(
        "Zapisana wiadomość e-mail", "Wklej ścieżkę do pliku .eml", "file",
        "Wiadomości e-mail (*.eml)", frozenset({"mail_message"}),
    ),
    "gmail": TargetType(
        "Konto Gmail", "konto@gmail.com",
        expected=frozenset({"mailbox_account"}),
        hint="Odczyt ustawień wymaga tokena OAuth2 w zmiennej GMAIL_ACCESS_TOKEN.",
    ),
    "logs": TargetType(
        "Dziennik zdarzeń bezpieczeństwa", "Wklej ścieżkę do eksportu JSONL", "file",
        "Dzienniki (*.auth.jsonl *.ssh.jsonl)",
        frozenset({"authentication_log", "ssh_journal"}),
        "Obsługiwane są eksporty .auth.jsonl i .ssh.jsonl.",
    ),
    "other": TargetType(
        "Inne źródło / automatyczne rozpoznanie",
        "Ścieżka, adres HTTPS, mail-domain:domena lub mailbox:konto",
        "file",
    ),
}


def audit_target(mode: str, raw: str) -> str:
    value = clean_user_path(raw)
    if not value:
        raise ValidationError(
            "Wybierz folder projektu do analizy." if mode == "project" else "Podaj cel audytu.",
        )
    target_type = TARGET_TYPES[mode]
    remote = "://" in value or value.startswith(("mail-domain:", "mailbox:"))
    if target_type.picker and (mode != "other" or not remote):
        path = Path(value).expanduser().absolute()
        if mode == "project" and not path.is_dir():
            raise ValidationError("Wybierz istniejący folder projektu.")
        if mode in {"file", "email", "logs"} and not path.is_file():
            raise ValidationError("Wybierz istniejący plik.")
        if mode != "other" or path.exists():
            value = str(path)
    elif mode == "github" and "://" not in value:
        value = f"https://github.com/{value.strip('/')}"
    elif mode == "domain":
        value = "mail-domain:" + value.removeprefix("mail-domain:").lower()
    elif mode == "gmail":
        value = "mailbox:" + value.removeprefix("mailbox:")

    kind = identify_target(value)
    if target_type.expected and kind not in target_type.expected:
        raise ValidationError(f"Wybierz cel typu „{target_type.title}”. {target_type.hint}".strip())
    return value


def network_details(plan: dict) -> str:
    hosts = ", ".join(plan["network_destinations"])
    if not hosts:
        return ""
    disclosures = "\n".join(f"• {message}" for message in plan["data_disclosure"])
    return f'Cel: {plan["target"]}\nPołączenie z: {hosts}\n\nDane do wysłania\n{disclosures}'


def prepare_plan(mode: str, raw: str, parameters: dict) -> dict:
    selector = parameters["dkim_selector"]
    if selector and not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector):
        raise AuditFieldError(
            "dkim",
            "Selektor DKIM musi mieć od 1 do 63 liter ASCII, cyfr, myślników lub podkreśleń.",
        )
    try:
        planned_options = dict(parameters)
        planned_options.pop("advisory_cache", None)
        return plan_audit(audit_target(mode, raw), **planned_options)
    except (OSError, ValueError) as error:
        message = str(error).strip() or "Sprawdź adres lub ścieżkę celu."
        raise AuditFieldError("target", message) from error


def validate_cache_path(raw: str | None) -> None:
    if not raw:
        return
    path = Path(raw).absolute()
    if linked(path) or (path.exists() and not path.is_file()) or not path.parent.is_dir():
        raise AuditFieldError("osv_cache", "Podaj ścieżkę pliku SQLite w istniejącym katalogu.")
