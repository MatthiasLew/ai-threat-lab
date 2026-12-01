# Przegląd stanu projektu AI Threat Lab

Data opracowania 2026-12-01, Europe/Warsaw.
Oceniony main `801f9940cf6602167d98c81e2f9e7d1dd7bf3df6`.
Wersja źródłowa 0.41.4, oznaczona jako unreleased.

## 1. Executive summary

Projekt ma działający, przetestowany rdzeń CLI/MCP do ograniczonych analiz
offline, zapisu dowodów, historii i eksportu raportów. Wspólny ScanService
obsługuje konsolę, API dla GUI oraz Agent Mode. Zakres poszczególnych
analizatorów jest częściowy i jawnie opisany. Wynik poprawnie zakończonego
przebiegu nadal oznacza analizę częściową.

Transport OpenAI/Gemini, walidacja strukturalna odpowiedzi, pakiety dowodowe,
cache i lokalny budżet są zaimplementowane. Jakość porad, zgodność konkretnego
konta/modelu i rzeczywiste rozliczenia wymagają odbioru z dostawcą. Redakcja
danych ma ograniczony zakres. Wskazana niżej obsługa PEM wymaga poprawy przed
kontrolowanym pilotażem AI z danymi wrażliwymi.

M4.11–M4.15 dostarczają testową infrastrukturę Linux, w tym rzeczywisty Bandit
w przypiętym sandboxie z autoryzacją. Publiczny scanner run pozostaje
BLOCKED z kodem 2. Interfejs graficzny jako aplikacja pozostaje poza
zaimplementowanym produktem; istnieje jego Python API.

Stan wydania offline oceniam jako CONDITIONAL. Warunki dotyczą domknięcia
P0, spójnego opisu zakresu i akceptacji wydania przez właściciela.
Bezpieczeństwo produkcyjnego wykonania zewnętrznych skanerów pozostaje
niezweryfikowane. Ukończenie rdzenia CLI/MCP i ograniczonego pilotażu AI
można zaplanować w czterech skończonych pakietach prac P0–P3.

## 2. Zakres i metoda

Nowa specyfikacja jest przeglądem dokumentacyjnym. Jej realizacja obejmuje
odczyt źródeł, dokumentacji, testów i istniejących wyników GitHub Actions.
Użyto trzech dodatkowych, niezależnych od autora danej części odczytów
technicznych. Są to przeglądy agentów AI, bez statusu formalnego review
GitHub lub zewnętrznego audytu.

Wcześniejsza, osobno autoryzowana część tej samej sesji obejmowała lokalną
weryfikację M4. Wyniki opisano oddzielnie w sekcji 8. Po nowej specyfikacji
praca ma charakter dokumentacyjny. Zapytania do płatnych dostawców AI nie
stanowią dowodu używanego w raporcie.

Przegląd prześledził reprezentatywne ścieżki wszystkich obszarów z tabeli
funkcji. Nie stanowi potwierdzenia poprawności każdej linii pakietu,
fuzzingu wszystkich parserów ani kompletnego audytu zależności natywnych.
Skan Codex Security nie wystartował z powodu nierozpoznania lokalnego
worktree przez jego MCP. Raport powstał z przeglądu źródłowego i artefaktów.

## 3. Repozytorium i GitHub

PR-y #28–#33 są MERGED. Zostały scalone 2026-11-23 w kolejności
#28 → #29 → #30 → #31 → #32 → #33. Końcowy merge dał oceniany main.
Lokalny wcześniejszy HEAD #33, `2f2384b`, ma identyczną zawartość drzewa
jak ten main. Osobny raport zawiera SHA, review i plan bezpiecznego
wycofania zmian w razie przyszłej potrzeby.
[Przegląd integracji M4](M4_15_FINAL_INTEGRATION_AUDIT.md).

GitHub zwrócił dla main `protected=false`, endpoint protection zwrócił
404 Branch not protected, a lista rulesets była pusta. Każdy z sześciu PR-ów
ma zero formalnych reviews i zero review threads. Zielone checks nie są
obecnie wymuszane ochroną gałęzi.

Najnowsze post-merge CI dla main zakończyło się 7/7.
[CI 45162592339](https://github.com/MatthiasLew/ai-threat-lab/actions/runs/45162592339).

## 4. Architektura i organizacja

| Obszar | Rola i granica |
| --- | --- |
| src/ai_threat_lab | Jeden pakiet z domenami analizy, raportowania, AI, treningu i integracji |
| cli.py, interactive_menu.py | Wejścia terminalowe, zgody, język i prezentacja |
| scan_engine.py, assessment.py, local_inventory.py | Wspólna orkiestracja i ograniczone kolektory |
| code_review.py, python_project_flow.py | Wybrane reguły AST i ograniczony przepływ między plikami |
| scan_bundle.py, local_history.py, report_io.py | Publikacja i weryfikowane odczyty zapisanych przebiegów |
| gui_api.py, scan_lifecycle.py | Publiczny kontrakt Python, zdarzenia i kooperatywne anulowanie |
| agent_service.py, agent_protocol.py, agent_mcp.py | Lokalne operacje i synchroniczne STDIO MCP |
| evidence.py, review_packets.py, ai_review.py | Przygotowanie dowodów i wiązanie interpretacji |
| ai_costs.py, gemini_adapter.py | Rezerwacje kosztów, cache, transport i obsługa błędów AI |
| tests | Regresje, fixture i testowe elementy runtime/sandboxa M4 |
| scripts, examples, docs, .github | Instalacja/build, konfiguracje przykładowe, kontrakty i CI |

Przepływ główny ma następującą postać.

```mermaid
flowchart TD
  CLI[CLI i menu] --> SERVICE[ScanService]
  API[Python API dla GUI] --> SERVICE
  MCP[Agent Mode i STDIO MCP] --> SERVICE
  SERVICE --> COLLECT[Ograniczone kolektory i reguły]
  COLLECT --> BUNDLE[Weryfikowany zapis przebiegu]
  BUNDLE --> REPORT[Raporty i historia]
  BUNDLE --> EVIDENCE[Minimalizacja i wybór pakietu]
  EVIDENCE --> CONSENT[Podgląd i zgoda użytkownika]
  CONSENT --> LEDGER[Lokalna rezerwacja kosztu]
  LEDGER --> MODEL[Adapter OpenAI lub Gemini]
  MODEL --> VALIDATE[Walidacja schematu i referencji]
  VALIDATE --> ADVICE[Oznaczona interpretacja doradcza]
```

MCP sam pracuje offline i nie wywołuje modeli. AI interpretuje dostarczone
obserwacje. Zebrane dane techniczne pozostają odrębnym źródłem.
ScanService zwraca partial lub partial_with_module_failures i ai_calls=0
(`scan_engine.py:394–438`).

Projekt wymaga Python >=3.12 i deklaruje zero obowiązkowych zależności
runtime. Zestaw dev obejmuje pytest, Ruff, build i coverage. Integracje
korzystają z opcjonalnej konfiguracji i zasobów zewnętrznych.
Zewnętrzne programy wymagane przez M4 są zależnościami infrastruktury
testowej. `pyproject.toml:1–23`.

Pakiet ma 122 pliki widoczne w inwentarzu src, w tym kod i dane.
Największe moduły Python mają 2188 linii (pdf_report), 1706
(finding_details), 1308 (interactive_menu) i 1103 (ai_costs). Wielkość
uzasadnia ostrożne utrzymywanie granic modułów; sama liczba linii nie
dowodzi błędu ani potrzeby przebudowy.

## 5. Tabela funkcji

IMPLEMENTED oznacza kod i kontrakt pokryty sprawdzonymi źródłami/testami.
PARTIAL opisuje dostarczony podzbiór funkcji. UNVERIFIED oznacza brak
odpowiedniego odbioru. NOT IMPLEMENTED oznacza brak ścieżki realizującej
daną funkcję w obecnym produkcie.

| Funkcja | Status | Zakres i ograniczenia |
| --- | --- | --- |
| Analiza lokalnego projektu/pliku | IMPLEMENTED | Ograniczony wybór plików, AST, konfiguracja, sekrety i manifesty; dane celu nie są wykonywane |
| Kompletny audyt dowolnego języka/frameworka | NOT IMPLEMENTED | Brak podstaw do deklaracji wyczerpującego wykrywania usterek |
| Statyczne reguły Python | PARTIAL | Wybrane reguły i przepływy; analizator międzyplikowy do 100 zebranych plików Python |
| Inwentaryzacja zależności i OSV | PARTIAL | Obsługiwane formaty/piny, opt-in dla sieci; dopasowanie advisory nie dowodzi osiągalności |
| Zapis JSON i HTML | IMPLEMENTED | Weryfikowane bundle, ograniczenia i błędy modułów zachowane w raporcie |
| Eksport PDF | IMPLEMENTED | Polski/angielski, układ wielostronicowy, powiązanie porad z dowodami |
| Pełny wizualny odbiór PDF | UNVERIFIED | QtPdf/rasteryzacja ma pominięcia w CI; struktura PDF i tekst nie zastępują odbioru wizualnego |
| Eksport/import SARIF | IMPLEMENTED | Osobne ścieżki Python CLI i eksportu raportu łącznego; import producenta zachowuje jego deklaracje |
| Lokalna historia i porównanie | IMPLEMENTED | Weryfikacja spójności plików; integralność lokalna nie ustala autentyczności producenta |
| Konsola PL/EN | IMPLEMENTED | Główne przepływy i raporty; kompletność tłumaczenia każdego błędu niskopoziomowego pozostaje UNVERIFIED |
| Agent Mode | IMPLEMENTED | Lokalne cele, zapisane pojedyncze przebiegi, wspólne usługi, ograniczone odpowiedzi |
| Dziewięć narzędzi MCP | IMPLEMENTED | Synchroniczny protokół STDIO; status dotyczy zapisanego bundle |
| Asynchroniczne zadania i anulowanie przez MCP | NOT IMPLEMENTED | Obecny protokół zachowuje synchroniczny kontrakt |
| Python API przygotowane dla GUI | IMPLEMENTED | Plan, uruchomienie, wyniki, historia, eksport, lifecycle i typowane wyjątki |
| Gotowa aplikacja GUI | NOT IMPLEMENTED | Frontend pozostaje osobną odpowiedzialnością |
| Adaptery OpenAI/Gemini | IMPLEMENTED | Konfiguracja, transport, dane strukturalne, błędy i rozliczenia lokalne |
| Realny odbiór modeli i jakości porad | UNVERIFIED | Wymaga konkretnego konta/modelu, danych kontrolnych i akceptacji kosztów |
| GitHub/HTTPS/DNS/Gmail | PARTIAL | Wybrane kolektory; prawdziwe konta, uprawnienia, kwoty i szerszy zakres UNVERIFIED |
| EML, HTML, HAR, nagłówki, Office i struktury binarne | PARTIAL | Skończone reguły i metadane; brak ogólnego wykrywania malware lub dowodu zachowania runtime |
| SMTP, głos, stock-avatar i stały komunikat telefoniczny | PARTIAL | Zgody, dzienniki i wybrane adaptery; realna dostawa/media/billing UNVERIFIED |
| Autonomiczna rozmowa/wiarygodna telemetria uczestników | NOT IMPLEMENTED | Obecne moduły ograniczają się do jawnie opisanych scenariuszy treningowych |
| Odkrywanie, planowanie i import zapisanych raportów Bandit | IMPLEMENTED | Publiczna funkcjonalność offline |
| Produkcyjne scanner run | NOT IMPLEMENTED | Bezwarunkowe BLOCKED i kod 2 |
| Owner-authorized Bandit E2E w Linux | IMPLEMENTED | Testowy, przypięty runtime i własne fixture; zakres opisany w sekcji 7 |

Podstawowe źródła obejmują `assessment.py:240–338`,
`gui_api.py:56–479`, `agent_mcp.py:17–27`, `readiness.py`,
`scanner_cli.py:44–49` oraz testy kontraktów CLI/GUI/Agent.

Dziewięć narzędzi to security_capabilities, security_plan, security_scan,
security_status, security_summary, security_findings, security_finding_detail,
security_compare i security_limitations. security_scan tworzy nowy bundle.
Pozostałe operacje nie stanowią interfejsu do uruchamiania dowolnych poleceń.

## 6. Warstwa AI

### Dane, pakiety i zgoda

Kolektory tworzą obserwacje przed etapem AI. Zapisane bundle są sprawdzane,
a wyprowadzone pola raportu odtwarzane. Dane z luźnego pliku są oznaczane
jako niezweryfikowane (`evidence.py:52–155`).

Przygotowanie aliasuje cele, zachowuje evidence_id oraz wszystkie
ograniczenia. Pakiety mają limity bajtów/liczby, a przekroczenie limitu
kończy się kontrolowanym błędem lub wymaga jawnego wyboru pakietu.
Minimizacja jest zaimplementowana, pełna anonimizacja pozostaje PARTIAL.
`evidence.py:158–189`, `review_packets.py:10–50`,
`ai_costs.py:382–439`.

Menu pokazuje wybrany pakiet, konfigurację i rezerwację kosztu. Przekazuje
skrót tego pakietu do adaptera, który odrzuca jego zmianę. CLI wymaga
dry-run albo jawnej flagi send-evidence; taka flaga nie jest sama w sobie
wymuszeniem wcześniejszego podglądu ze skrótem.
`interactive_menu.py:1051–1113`, `integration_cli.py:340–344,394–425`,
`gemini_adapter.py:327–366`.

### Transport Gemini i odpowiedź

Gemini używa generateContent pod stałym endpointem. Klucz jest pobierany
z GEMINI_API_KEY i umieszczany w nagłówku x-goog-api-key. Żądanie zawiera
instrukcję systemową, dane użytkownika, limit wyjścia, jeden wariant,
temperaturę zero oraz brak narzędzi modelu. Dla rodziny gemini-2.5 adapter
ustawia thinkingBudget=0. Identyfikator modelu przechodzi kontrolę składni,
która nie potwierdza jego dostępności na koncie.
`gemini_adapter.py:125–181`.

Adapter sprawdza typ i kompletność odpowiedzi, odmowę, finish reason,
niedozwolone części narzędziowe oraz usage. Walidator wymaga właściwych
pól, ograniczeń tekstu i dokładnie jednego odwołania do każdego
oczekiwanego evidence_id. Dołączanie porady zachowuje oryginalne wyniki
techniczne i oznacza interpretację jako niezweryfikowaną.
`gemini_adapter.py:209–288,384–389`, `ai_review.py:77–100,345–418`.

Te kontrole potwierdzają spójność referencji i formatu. Trafność twierdzeń,
skuteczność proponowanych poprawek i odporność konkretnego modelu na
treść instrukcyjną w dowodach pozostają UNVERIFIED. Test z
SimulatedGeminiWire zwracającym przykład wygenerowany przez aplikację
sprawdza granice serializacji i aplikacji, bez oceny rzeczywistego modelu.
`tests/test_stage4_gemini_diagnostics_and_e2e.py:340–396`.

### Koszty, cache i błędy

CostLedger rezerwuje koszt przed wysłaniem żądania w transakcji SQLite.
Kontroluje budżet i liczbę wywołań w dobie UTC, odrzuca równoległy
identyczny pending request oraz wiąże cache z konfiguracją, dowodami,
modelem, dostawcą, językiem i kontraktem. Domyślne TTL cache wynosi zero.
Po odpowiedzi zapisuje usage. Niepewne zakończenie pozostawia rezerwację
do kontroli operatora. Błędy i niepoprawne odpowiedzi nie powodują
automatycznego płatnego ponowienia.
`ai_costs.py:238–343,475–568`.

Jest to lokalna kontrola jednego dziennika i skonfigurowanych stawek.
Ledger i cache nie zapewniają szyfrowania ani retencji u dostawcy.
Limit konta dostawcy, synchronizacja faktur, budżety między niezależnymi
ledgerami i polityka retencji dostawcy pozostają poza kontraktem.
Timeout transportu jest limitem operacji socketu; pełny deadline transakcji
i zachowanie DNS/dostawcy wymagają odbioru.
[Kontrakt AI](AI_OFFLINE_ACCEPTANCE.md), [Gemini](GEMINI_API_ADAPTER.md).

### Brakujący odbiór AI

Potrzebny jest skończony zbiór kontrolny z oceną poprawności merytorycznej,
przydatności poprawek i niepopartych twierdzeń. Należy zweryfikować
wybrany model, uprawnienia konta, schemat, tokeny, thinking, błędy/kwoty
i rzeczywisty rachunek. Warunkiem takiego przyszłego odbioru jest osobna
zgoda na koszty oraz bezpieczny, zatwierdzony materiał wejściowy.

## 7. M4.11–M4.15 i Bandit

| Etap | Dostarczony element | Dowód i pozostałe ograniczenie |
| --- | --- | --- |
| M4.11 | ELF, CPython 3.12.12, 13 wheeli i importy/pluginy | Przypięte bajty i wybrana closure; zakres własnych diagnostyk |
| M4.12 | cgroups, intencje, rejestr i odzyskiwanie | Testy CPU/memory/pids; blokowe I/O i awaria hosta pozostają odrębnymi bramkami |
| M4.13 | Bandit 1.7.8 na własnych fixture | Kod 0/1/2, SARIF i wyłączna publikacja na delegowanym Linux |
| M4.14 | Owner IPC, osobne UID, klucz w pamięci, nonce | Rzeczywisty kernel/PTY w testach; wdrożenie tożsamości właściciela pozostaje otwarte |
| M4.15 | Cały przepływ od review do publikacji | Te same sealed memfd dla brokera i launchera, redeem przed bramką procesu, 25 przypadków |

Linux wymaga odpowiedniego systemowego Bubblewrap, readelf, libseccomp,
przypiętego obrazu Linux amd64 i wheeli, delegacji cgroup v2 oraz
koordynatora testowego uruchamiającego odrębne UID. Rootfs i scratch
w testowym wyjątku io.max są prywatnym tmpfs, z ograniczonym scratch.

Windows ma syntetyczne testy AppContainer/Job Object. Produkcyjny handoff
runtime'u, quota scratch, zewnętrzna odmowa sieci i pełny cykl awarii
pozostają niezweryfikowane. Końcowy produkt Python działa na Windows;
ta obserwacja nie rozszerza zakresu Windows scanner runnera.

Rzeczywiste wywołanie Bandit pozostaje w tests, poza publicznym produkcyjnym
wejściem. Do dalszej integracji wymagane są środowisko i wdrożenie
produkcji, jawny model odtwarzania stanu, blokowe io.max oraz odpowiednie
kontrole danej platformy. Publiczna blokada jest warunkiem obecnej oceny.

## 8. Testy i CI

Odczytano i pobrano sześć artefaktów JUnit/coverage z post-merge run
45162592339. Wszystkie siedem jobs jest success. Każde zadanie verify
obejmuje Ruff, pytest, oba progi, wheel/sdist i instalację czystego
pakietu z odbiorem CLI oraz rzeczywistego STDIO MCP.

| Matryca | PASS / SKIP | Instrukcje pokryte / wszystkie | Gałęzie pokryte / wszystkie | Combined |
| --- | --- | --- | --- | --- |
| Ubuntu 3.12 | 3957 / 68 | 13728/14613 (93,94%) | 5069/5622 (90,16%) | 92,89% |
| Ubuntu 3.13 | 3957 / 68 | 13728/14613 (93,94%) | 5069/5622 (90,16%) | 92,89% |
| Ubuntu 3.14 | 3957 / 68 | 13537/14422 (93,86%) | 5069/5622 (90,16%) | 92,83% |
| Windows 3.12 | 3940 / 85 | 13750/14613 (94,09%) | 5072/5622 (90,22%) | 93,02% |
| Windows 3.13 | 3940 / 85 | 13748/14613 (94,08%) | 5070/5622 (90,18%) | 93,00% |
| Windows 3.14 | 3940 / 85 | 13557/14422 (94,00%) | 5070/5622 (90,18%) | 92,93% |

Każda matryca zebrała 4025 przypadków. Failures/errors wynoszą zero.
Combined oznacza (pokryte instrukcje + pokryte gałęzie) podzielone przez
ich łączną liczbę. `scripts/check_coverage.py:11–20` wymusza niezależne
90% combined i 90% branch na niezaokrąglonych licznikach. Coverage dotyczy
pakietu Python; nie obejmuje pełnej poprawności kernela, natywnych
bibliotek, izolacji ani jakości wykrywania.

Reference job uruchomił 2 pinned diagnostics z 3 skipped oraz 53 testy
owner IPC.
Z 53 testów owner IPC 12 używa rzeczywistych odrębnych UID/PTY;
pozostałe 41 sprawdza logikę, formaty i transport jednostkowo, także z mockami.
Osobny krok combined raportuje 25 skipped/BLOCKED, ponieważ
brakuje dedykowanej delegacji i przekazania cache do tego kroku.
Tych przypadków nie zaliczono jako PASS.

Najważniejsze pominięcia w zwykłej matrycy Ubuntu to 25 combined,
12 oddzielnych UID/PTY, 14 delegowanych cgroups, 3 real Bandit,
2 pinned OCI i 1 block-I/O. Dodatkowo pomijane są kontrole specyficzne
dla Windows i opcjonalny QtPdf. Windows pomija 33 Bubblewrap, 25 combined,
12 owner IPC, 4 memfd, block-I/O i pozostałe przypadki POSIX/QtPdf.
Pełna lista i powody są w artefaktach JUnit tego run.

Wyniki lokalne pochodzą z wcześniejszej części sesji, autoryzowanej przed
nową specyfikacją dokumentacyjną. Ruff przeszedł, podzbiór lokalny dał
97 passed/48 skipped. Odtworzony, delegowany WSL2 dał 78 passed w 229,70 s
z plikiem JUnit, w tym 25 combined oraz 53 owner IPC. Jest to osobny
dowód lokalny. Starsza deklaracja 25/478,99 s została zachowana jako
wynik historyczny w M4.15, bez sumowania powtórzeń.

## 9. Konkretne problemy i luki dowodowe

Priorytet problemu i priorytet pakietu prac z sekcji 11 są odrębnymi
skalami. Poniższe obserwacje nie obejmują wykonania nowych repro po
specyfikacji dokumentacyjnej.

| ID / znaczenie | Lokalizacja | Ustalenie i kryterium poprawy |
| --- | --- | --- |
| R1 P2, prywatność opcjonalnego AI | ai_costs.py:35–42,414–417 | Dla dostarczonego assessmentu regex PEM obejmuje nagłówek BEGIN, pozostawiając treść bloku; scrub dotyczy tylko evidence. Inne pola tekstowe pakietu nie są objęte tym samym scrub. Przejrzeć pełne bloki i wychodzące pola przyjmujące tekst wejściowy; dodać bezpieczne regresje. Potwierdzone statycznie ograniczenie redakcji, bez dowodu rzeczywistego wysłania sekretu |
| R2 P3, własność danych API | gui_api.py:189–193; scan_engine.py:138–179 | dict(SCAN_PROFILES) pozostawia współdzielone zagnieżdżone słowniki. Zmiana katalogu zwróconego klientowi może zmienić późniejsze domyślne profile. Ustalić własność lub zwracać niezależne wartości i sprawdzić kontrakt |
| R3 P3, opis eksportów | README.md:188; GUI_API_HANDOFF.md:236; gui_api.py:377–433 | Ogólna odmowa nadpisania i wyłącznie zewnętrzna lokalizacja nie opisują regeneracji w run/exports dla PDF/SARIF/PL HTML. Ujednolicić opis wyjątku i rozróżnić ścieżki formatów |
| R4 P3, aktualność etapów | M4_TODO.md:8–13,18–21; M4_ROADMAP.md:20–25 | Checklisty mieszają ukończone testy z nieukończonym wdrożeniem produkcyjnym; krok IPC nadal jest nazwany następnym. Oznaczyć zakres i historyczność |
| R5 P3, dowód M4 | pinned_cpython_payload.py:65–72,91–124; test_scanner_sandbox.py:410–412 | Import origins/meta_path są weryfikowane w osobnej diagnostyce; gałąź skanu nie publikuje ani nie asercjuje całego tego zestawu ponownie. Opisywać dowód etapowy; przyszła regresja może sprawdzać go bezpośrednio podczas combined |
| R6, proces wydania | GitHub main protection/rulesets/reviews | Brak wymuszenia checks i niezależnego review. Skonfigurować ochronę przed oficjalnym wydaniem; nie utożsamiać stanu checks z akceptacją autora |
| R7 P3, dostępność CI | scripts/fetch_cpython_reference.py:24; .github/workflows/ci.yml:11 | Jednorazowe pobranie OCI może zakończyć cały graf przed matrycą. Przy automatycznym push dokumentacji 2026-12-01 wystąpił HTTP 400. Rozpoznać przyczynę i ewentualne błędy przejściowe; bounded retry/cache musi zachować pin, rozmiar i odmowę błędów integralności |

R1 dotyczy przede wszystkim dostarczonego pliku assessment. Przyjęcie
tekstu sprawdza jego strukturę, a interpretation_evidence zachowuje treść
po ograniczonej zamianie prefiksu. Dalej compact_evidence i
BudgetedAI.explain przekazują tekst do adaptera oraz body żądania Gemini.
Transport nie wykonuje kolejnego scrub. To potwierdzone statycznie
ograniczenie końcowej redakcji, bez dowodu rzeczywistego wysłania sekretu.
Ścieżka obejmuje evidence.py:132–174, audit_report.py:69–70,
assessment.py:24–28, ai_costs.py:503–541, gemini_adapter.py:152–181
i http_client.py:163–168.

Standardowy lokalny detektor emituje lokalizację i informację o wzorcu
poświadczenia z pominiętą wartością (local_inventory.py:110–124).
Import SARIF ma odrębny scrub (sarif_review.py:26–36,
code_snippet.py:59–75). Nie wykazano automatycznego wycieku PEM z tych
kolektorów. Niesanitowane pola dostarczonego assessmentu nie oznaczają,
że statyczne rekomendacje reguł zawierają sekrety.

Jawna zgoda i dokładny podgląd w menu ograniczają ryzyko. CLI wymaga
zgody, bez wymuszenia wcześniejszego podglądu ze skrótem. Poprawa powinna
objąć pełne bloki PEM oraz wszystkie wysyłane pola przyjmujące tekst
wejściowy, z zachowaniem identyfikatorów i ograniczeń raportu.

Kandydat awarii parsera brokera po głębokim JSON został odrzucony jako
potwierdzone naruszenie Linux. Wcześniejszy wynik dotyczył parsera Windows
i mockowanego transportu; rzeczywisty Linux 3.14.4 odrzucił komunikat od
dozwolonego UID i kontynuował obsługę. Dostępne dowody nie uzasadniają
wniosku o obejściu autoryzacji.

Pozostałe punkty utrzymania wymagają ostrożnego zakresu.

- GUI API importuje fabryki z scan_cli i workbench_cli
  (`gui_api.py:48,500`). Wspólna warstwa usług istnieje; kierunek zależności
  zwiększa sprzężenie.
- Kolektory zachowują failed/partial, ale ogólne except usuwają kategorię
  błędu (`scan_engine.py:273–285,318–325,350–358`). Przydatna byłaby skończona,
  zredagowana diagnostyka bez surowych odpowiedzi i danych.
- Callbacki są synchroniczne i mogą opóźniać kooperatywne anulowanie
  (`scan_lifecycle.py:82–101`). To opisany kontrakt, bez dowodu deadlocka.
- Pobranie wyników tworzy naraz szczegóły, tekst i HTML
  (`gui_api.py:288–290`). Ewentualna optymalizacja wymaga pomiaru.
- Metadane rule_context/rule_groups w preview nie są automatycznie całym
  rzeczywistym promptem dostawcy (`ai_review.py:241–318`,
  `gemini_adapter.py:350–366`). Korzyści tokenowe wymagają pomiaru wire/usage.

Nie potwierdzono w tym przeglądzie nowego P0/P1. Nie zmieniano aplikacji.

## 10. Utrzymywalność, jakość i efektywność

Ruff i wysoka coverage są mocnymi bramkami regresji w skonfigurowanym
zakresie. Konfiguracja Ruff obejmuje E/F/I; repo nie wymusza tu strict
type-checkingu ani pełnego format gate. Pokrycie gałęzi nie ocenia jakości
wyjaśnień AI lub precyzji analizatorów.

Istnieją optymalizacje ponownego użycia bajtów i AST. Batch jest ograniczony
do dziesięciu lokalnych celów i przetwarzany sekwencyjnie. Wzrost profilu
extended do 5000 plików nie zwiększa automatycznie limitu międzyplikowego
flow do 5000. `local_inventory.py:166–168,284–286`,
`python_project_flow.py:11–14,351–355`, `batch_scan.py:19–21,128–155`.

Historyczne liczby real-project precision/recall i nieudokumentowane
przyspieszenia zostały wycofane. Aktualny projekt nie ma na tej podstawie
potwierdzonej precyzji/recall dla rzeczywistych repozytoriów. Benchmarki
małych fixture i tracemalloc nie ustalają pełnego RSS procesów potomnych.
[Real-project validation](REAL_PROJECT_VALIDATION.md),
[Performance](PERFORMANCE_REPORT.md).

## 11. Skończony plan P0–P3

Estymaty są planistycznymi osobodniami jednego inżyniera znającego kod,
przy dostępnych kontach, reviewerze i zwykłym runnerze. Nie są zmierzonym
czasem ani zobowiązaniem kalendarzowym. Łącznie 12–24 osobodni dla rdzenia
CLI/MCP, odbioru jednego dostawcy AI i istniejącego kontraktu GUI.
Nowy frontend oraz produkcyjny Windows scanner runner nie mieszczą się
w tej estymacie.

| Pakiet | Szacunek | Cel i wymagania | Kryterium ukończenia |
| --- | --- | --- | --- |
| P0 Stabilizacja | 2–4 dni | R1/R2, zgodna dokumentacja eksportów i M4, przegląd niezależny, ochrona main, kandydat offline | Regresje redakcji i własności profili, 7 checks, oba progi 90%, instalacja z wheel/sdist i jednoznaczny zakres wydania |
| P1 Integracja | 3–6 dni | Dedykowany Linux runner z UID/cgroups, archiwizacja runtime/skip, instrukcje instalacji i odbiór wspieranego Windows core | Wymagany Linux E2E daje PASS zamiast SKIP; odtwarzalna instalacja; lista blokad produkcyjnego skanera pozostaje jawna |
| P2 Funkcjonalność AI | 5–10 dni | Odbiór jednego wskazanego modelu/dostawcy po zgodzie na koszty, zamrożony zbiór np. 30 przypadków, niezależna ocena porad, konsument istniejącego GUI API | Każdy przypadek ma ocenę faktów, rekomendacji i kosztu; błędy/niepewność są czytelne; istniejący frontend, jeżeli dostarczony, przechodzi uzgodniony przepływ od skanu do raportu |
| P3 Ulepszenia | 2–4 dni | Zamrożony mały zbiór rzeczywistych projektów i rozmiarów syntetycznych, pomiary czasu/RSS/cache | SHA wejść i narzędzia, zachowane raporty, ręczne etykiety, mianowniki metryk i lista pominięć; optymalizacja tylko według pomiarów |

Decyzję o publicznym zewnętrznym scanner run należy podjąć przed
rozszerzeniem P1. Obecny plan kończy ograniczony produkt offline bez
tej funkcji. Włączenie jej do zakresu wymaga wcześniejszego zamknięcia
bramek produkcyjnych danej platformy i osobnej estymacji, w szczególności
Windows, blokowego I/O i recovery. Nie należy zastępować tej decyzji
serią kolejnych automatycznie dopisywanych etapów.

## 12. Kryteria zakończenia

1. Właściciel zatwierdza zamrożony zakres 0.41.4 CLI/MCP i jawne wyłączenia.
2. Problemy P0 mają poprawki i regresje, a niezależny reviewer potwierdza
   ich zakres. Main wymusza uzgodnione checks i review.
3. Wheel/sdist, czysta instalacja, PL/EN, historia, eksporty i STDIO MCP
   przechodzą odbiór na Linux/Windows Python 3.12–3.14.
4. Raport podaje ograniczenia i błędy modułów, oddziela dane techniczne od
   porad oraz zachowuje spójność zapisanych dowodów.
5. Jeśli AI należy do odbieranego wydania, konkretny model ma zaakceptowany
   zbiór jakościowy, jawny koszt i obsługę błędów. W innym przypadku
   adapter ma status offline-tested/live-unverified.
6. Jeżeli GUI należy do odbieranego wydania, dostarczony frontend przechodzi
   uzgodniony scenariusz na istniejącym API. Samo API nie domyka GUI.
7. Testowe M4 i produkcyjny skaner mają odrębne statusy. Publiczna blokada
   obowiązuje do spełnienia osobnych bramek produkcyjnych.
8. Publikacja Release następuje dopiero po osobnej decyzji właściciela.

## 13. Rekomendowany następny etap

Rozpocząć P0 od redakcji danych w istniejącym pakiecie AI, kontraktu
własności profili, zgodności dokumentacji i niezawodności pobrania OCI w CI. Zachować obecne API,
analizatory i blokadę scanner run. Po zielonych regresjach i review
zamrozić wydanie offline, a następnie wykonać ograniczony odbiór jednego
dostawcy AI. Dalsze rozszerzenia powinny wynikać z tych wyników.
