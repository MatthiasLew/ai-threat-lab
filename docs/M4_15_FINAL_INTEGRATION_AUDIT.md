# Końcowy przegląd integracji M4.15

Data opracowania 2026-12-01, Europe/Warsaw.
Przegląd dotyczy zakresu
`ce063f8a63415a742a6240ef6bc5d032412290fd..801f9940cf6602167d98c81e2f9e7d1dd7bf3df6`.

## Decyzja

**READY FOR MERGE w zadeklarowanym zakresie testowym i offline.**
Jest to rekomendacja techniczna po przeglądzie. Wszystkie PR-y #28–#33 są
już MERGED, więc praktycznie jest to ocena dokonanej integracji.
Raport nie nadaje formalnego approval GitHub i nie zatwierdza produkcyjnego
uruchamiania skanera ani publikacji wydania.

Nie potwierdzono blokującego naruszenia autoryzacji lub izolacji w tym
zakresie zmian. Main po merge przeszedł siedem zadań CI, a jego treść jest
identyczna z końcowym drzewem #33. Publiczny scanner run nadal kończy się
BLOCKED i kodem 2.

Warunki tej decyzji obejmują zaufany koordynator testowy i kod launchera,
odrębne UID, przypięte własne fixture i zachowanie blokady publicznego
wykonania. Gotowość całego produktu i AI ma szersze ograniczenia opisane
w [PROJECT_STATUS_REVIEW.md](PROJECT_STATUS_REVIEW.md).

## 1. Metoda i zakres dowodów

Przejrzano 44 zmienione pliki tekstowe całego stosu oraz niezmienione
wywołania potrzebne do ustalenia granic. Osobne odczyty techniczne
obejmowały owner IPC, runtime/recovery oraz dokumentację/CI.
Reviewerzy byli agentami AI; formalne reviews GitHub pozostają puste.

Próba uruchomienia skilla Codex Security zakończyła się błędem rozpoznania
lokalnego worktree przed utworzeniem skanu. Poniższe wyniki pochodzą
z odczytu źródeł, API GitHub, pobranych artefaktów i osobno wskazanych
lokalnych wyników. Nie są raportem ukończonego automatycznego skanu.

Wcześniejsza specyfikacja zezwalała na weryfikację M4. W jej ramach
odtworzono ograniczony Linux E2E i podzbiór testów. Wyniki opisano poniżej.
Po przejściu do specyfikacji dokumentacyjnej dalsze prace opierały się
na odczytach i istniejących wynikach. Produkcyjnego skanera nie uruchomiono.

## 2. Stan GitHub

Aktualny main to `801f9940cf6602167d98c81e2f9e7d1dd7bf3df6`.
HEAD #33 pozostał `2f2384beb6ec94d7a164127fba259d0cc518868a`.
Porównanie drzew tych commitów dało zero różnic.

Wszystkie PR-y są MERGED i isDraft=false. Dla zamkniętych PR-ów GitHub
zwraca mergeable/mergeStateStatus UNKNOWN. Nie jest to informacja o nowym
konflikcie otwartego PR.

| PR | HEAD | Base przy zakończeniu | Merge commit | Merge UTC 2026-11-23 |
| --- | --- | --- | --- | --- |
| #28 | 0c56c2b3a5d0847139927ef2120dc1d82e774963 | main, ce063f8 | 06916984a1f933aa122550187236b2aa15f54a76 | 11:07:51 |
| #29 | 67ce97e19fd2f00ff70177a78d8b26b1e6871b64 | main, 0691698 | a87bbc3fb874df194339cacb81e04b3e16fd2e93 | 11:08:28 |
| #30 | a32db14524bf5072bc5492029f734ce5200f7f76 | main, a87bbc3 | d84b0a93f2917b45e05f710b47787114db85303d | 11:08:42 |
| #31 | 85fa4f581c746da1abd8e007446d393d6e95ac6b | main, d84b0a9 | 74ffd48cdd994704b26b7805ee5879e0e9e2d91a | 11:08:57 |
| #32 | ccb58f143b70ccb4e7d86ceff1f462b24de7d8b5 | main, 74ffd48 | b23a8e7733d7f4abb1419af94f419913f40c9a1d | 11:09:16 |
| #33 | 2f2384beb6ec94d7a164127fba259d0cc518868a | main, b23a8e7 | 801f9940cf6602167d98c81e2f9e7d1dd7bf3df6 | 11:09:30 |

Każdy PR ma zero formalnych reviews, zero komentarzy konwersacji i zero
review threads; sprawdzono również brak kolejnej strony w GraphQL.
Stan tych pól nie jest niezależnym audytem kodu.

Main ma protected=false, protection zwraca 404 Branch not protected,
a rulesets jest puste. To potwierdzona luka procesu utrzymania,
bez wskazania konkretnego nieautoryzowanego push.

## 3. Ocena poszczególnych PR

APPROVE w tabeli oznacza wyłącznie brak zidentyfikowanego technicznego
blockera w opisanym zakresie. Nie zmieniano statusu review w GitHub.

| PR | Ocena | Uzasadnienie i granice |
| --- | --- | --- |
| #28 | APPROVE | Stabilizacja offline, zachowany build/clean install, artefakty CI i oba progi coverage; ograniczenia produktu jawne |
| #29 | APPROVE | Sprawdzanie przypiętego OCI/ELF, natywnych rozszerzeń i importów; komponenty testowe |
| #30 | APPROVE | Wymagana delegacja, intencje i sprawdzana tożsamość recovery; io.max i okna awarii są jawnie ograniczone |
| #31 | APPROVE | Rzeczywisty Bandit na własnych fixture, kod 0/1/2, SARIF i wyłączna publikacja |
| #32 | APPROVE | Niezależne UID/PTY, SO_PEERCRED, klucz w brokerze, związanie planu i jednorazowe zużycie; bez wdrożenia produkcyjnego |
| #33 | APPROVE | Łączy powyższe elementy na tych samych sealed obiektach, z odmowami, współbieżnością i kontrolą publikacji |

## 4. Przepływ i istotne granice

1. Koordynator sprawdza pin OCI i wheeli, buduje snapshot oraz przypięty
   runtime dla stałego payloadu testowego.
   ELF obejmuje PT_INTERP, NEEDED i dopuszczony RPATH/RUNPATH. Zależności
   przechodnie trafiają do tego samego drzewa.
   `tests/cpython_oci.py:42–128`, `tests/cpython_elf.py:18–73`.
2. Każdy plik trafia do memfd z seal write/grow/shrink/seal i limitem
   pojedynczego pliku. Sealed metadata wskazuje role, deskryptory, rozmiary
   i SHA. Wczytanie używa pread, sprawdza seals, digest, liczbę plików
   i łączny limit 128 MiB.
   `scanner_staging.py:13–39`, `tests/owner_bandit_handoff.py:89–175`.
3. Broker i launcher otrzymują te same deskryptory przed review i niezależnie
   odtwarzają ScannerReview. Broker zamyka przekazane deskryptory i dopiero
   wtedy generuje klucz. Launcher zachowuje je do uruchomienia.
   `tests/owner_bandit_fixture.py:39–66`.
4. Record wiąże plan, policy, snapshot/runtime, użytkowników, generację,
   key_id i protokół. Digest operacji wchodzi do podpisanego
   authorization_context. Sam fingerprint nie wydaje zgody.
   `scanner_owner_ipc.py:135–153,186–193`,
   `scanner_approval.py:43–81`.
5. Broker sprawdza kernelowe SO_PEERCRED, oddziela owner i launcher,
   odrzuca obcy UID przed parsowaniem. Owner klient sprawdza tożsamość
   brokera, odbiera cały ograniczony manifest, weryfikuje digest i pyta
   przez własny controlling terminal o pełną frazę operacji.
   `scanner_owner_ipc.py:26–35,156–193,220–255`.
6. Redeem zeruje pending grant przed próbą zapisu. SQLite używa
   BEGIN IMMEDIATE, synchronous=FULL i unikalnego nonce. Pozytywna
   odpowiedź następuje po commit. Utrata odpowiedzi lub późniejsza
   awaria launchera nie odtwarza zgody.
   `scanner_owner_ipc.py:199–217`, `scanner_approval.py:117–152`.
7. Launcher porównuje własny fingerprint i policy, wymaga cgroups,
   sprawdza odczyt limitów i dopiero wtedy otwiera bramkę nadzorcy.
   Do Bubblewrap trafiają zachowane bajty. Oryginalne ścieżki wejścia
   i interpretera nie są ponownie otwierane po review.
   `tests/owner_bandit_handoff.py:178–245`.
8. Sandbox ma przypięty CPython, zależności i pakiety; prywatną sieć,
   seccomp, read-only tmpfs root i ograniczony scratch. Brak zapisywalnego
   trwałego host mount jest warunkiem testowego wyjątku io.max.
   `tests/pinned_cpython_payload.py:6–124`.
9. Publikacja następuje po zakończeniu nadzoru, dopuszczonym kodzie
   producenta i walidacji SARIF. Niekompletne, zbyt duże, uszkodzone
   lub powtórne publikacje są odrzucane.
   `tests/owner_bandit_handoff.py:248–288`, `scanner_report.py:12–30`.

Właściciel testowy jest symulowany przez koordynator wpisujący decyzję
przez rzeczywisty PTY osobnego UID. To dowód kanału i uprawnień w teście,
bez potwierdzenia tożsamości człowieka w wdrożeniu.

Kod i jego katalogi w teście są root-owned, jawnie 0644/0755 także po
kopii z DrvFS. Agent UID jest inny od owner/broker/launcher i nie ma
zapisu do kodu ani dostępu do prywatnego ledgera/pamięci brokera.
Zaufany koordynator, launcher, systemowe narzędzia i kernel należą do TCB.
Hostowy readelf/Bubblewrap są częścią tego zaufania; nie stanowią
bibliotek używanych jako fallback wewnątrz przypiętego scanner rootfs.

## 5. Znaleziska i odrzucone hipotezy

W zmienionym zakresie nie potwierdzono P0, P1 ani P2 naruszenia
bezpieczeństwa aplikacji. Potwierdzone niższe kwestie i ryzyka procesu
mają następującą postać.

| ID / ocena | Lokalizacja | Dowód, znaczenie i propozycja |
| --- | --- | --- |
| M-D1 P3, dokumentacja | docs/M4_TODO.md:8–13,18–21; M4_ROADMAP.md:20–25 | Te same cele testowe są ukończone i nadal opisane jako następne/nieukończone. Oddzielić wdrożenie produkcyjne od ukończonych fixture |
| M-D2 P3, zakres dowodu | tests/pinned_cpython_payload.py:65–72,91–124; test_scanner_sandbox.py:410–412 | Zestaw origins/meta_path jest sprawdzany w osobnej diagnostyce; scan branch usuwa jego print i nie powtarza całego zestawu asercji. Ograniczyć opis combined do dowodu etapowego lub dodać w przyszłości właściwą regresję |
| M-G1 P2, governance | Ochrona main, rulesets i reviews GitHub | Zmianę można scalić bez wymaganych checks i niezależnego review. Zalecana ochrona jest poniżej; to luka procesu, bez dowodu nieautoryzowanej zmiany |

M-D2 nie wykazał importu z hosta. Przypięte bajty, zamknięty layout i
osobny import test stanowią przeciwdowód dla takiego twierdzenia.

Hipoteza awarii Linux broker po głębokim JSON nie została potwierdzona.
Parser Windows z mockowaną warstwą transportu dawał błąd stosu, natomiast
realny Linux 3.14.4 przyjął ograniczony komunikat od UID launchera,
odpowiedział denied i pozostał aktywny. Nie zaliczono tego do znalezisk.

Okno mkdir przed zapisem tożsamości recovery pozostawia pustą grupę do
ręcznej kontroli. Test i dokumentacja opisują to wprost. Z kolei śmierć
nadzorcy między zwolnieniem bramki G a ustanowieniem parent-death handling
Bubblewrap wymaga jeszcze dedykowanej kontroli. Obecny SIGKILL test zaczyna
się po wejściu Bandit w analizę. Jest to luka pokrycia istniejącego gate,
bez potwierdzonego obejścia izolacji w tym przeglądzie.

Ograniczenie redakcji pakietu AI znalezione w szerszym przeglądzie projektu
istnieje poza zmianami #28–#33. Ma osobny status R1 i nie jest podstawą
do przypisania regresji stosowi M4.
[Przegląd projektu](PROJECT_STATUS_REVIEW.md).

## 6. CI i artefakty

Sprawdzono najnowsze zakończone PR CI dla każdego pierwotnego HEAD.

| PR | Run | Wynik |
| --- | --- | --- |
| #28 | 43453189597 | success |
| #29 | 43459561902 | success |
| #30 | 43463125985 | success |
| #31 | 43466263930 | success |
| #32 | 43472912928 | success |
| #33 | 44516491112 | success |
| Końcowy main | 45162592339 | success, 7/7 |

Pośrednie main CI dla merge commitów #29–#32 mają status cancelled.
Nie należy przypisywać im zaliczonego finalnego odbioru po każdym merge.
Finalny main ma własny pełny zielony przebieg.
[Post-merge CI](https://github.com/MatthiasLew/ai-threat-lab/actions/runs/45162592339).

Pobrano wszystkie sześć artefaktów JUnit/coverage finalnego main.
Każda matryca zawiera 4025 przypadków, zero failures i zero errors.
Ubuntu daje 3957 passed/68 skipped, Windows 3940 passed/85 skipped.
Zakres instrukcji to 93,86–94,09%, combined 92,83–93,02%, branch
90,16–90,22%. Surowe liczniki i tabela każdej konfiguracji są w
[przeglądzie projektu](PROJECT_STATUS_REVIEW.md#8-testy-i-ci).

Ruff, oba progi 90%, build wheel/sdist i clean installed package
z CLI/MCP przechodzą w każdym verify. Reference job ma 2 pinned
diagnostics passed/3 skipped, 53 owner IPC passed i 25 combined skipped.
W owner IPC 12 przypadków sprawdza realne odrębne UID/PTY. Pozostałe
41 to jednostkowa kontrola logiki, formatów i transportu, także z mockami.

Najważniejsze BLOCKED/skipped obejmują brak dedykowanej delegacji,
kont uprzywilejowanego koordynatora i block-I/O; zwykła matryca nie jest
runnerem combined. Pozostałe skip są platformowe lub dotyczą
opcjonalnej rasteryzacji QtPdf. Pełny rozkład jest w raporcie projektu
i JUnit. Żadnego z 25 skipped nie przeliczono na PASS.

## 7. Dowody lokalne i ich zakres

W odtworzonym wcześniej autoryzowanym przebiegu bieżącej sesji WSL2
uzyskano 78 passed w 229,70 s, obejmujące 25 combined i 53 owner IPC.
Zachowano log oraz JUnit pod lokalnym katalogiem dowodowym
`%TEMP%/atl-final-audit-20261130/`.
Runtime hosta był Linux/Python 3.14.4, a scanner wewnątrz sandboxa
pozostawał przypiętym CPython 3.12.12/Bandit 1.7.8.

Wyniki obejmują clean exit 0, B101 exit 1 LOW/HIGH na linii 3,
bad-config/bad-formatter exit 2 bez publikacji; podmianę źródeł;
zmiany snapshot/interpreter/config/limit/policy; odmowę agenta i ownera;
brak zgody, replay, dwa launchery, utratę odpowiedzi po commit,
śmierć brokera/launchera, nową generację, timeout, anulowanie, nadmiar
raportu, uszkodzony SARIF, powtórną publikację, SIGKILL/recovery oraz
rzeczywistą cgroup v2 bez CPU.

Timeout/cancel/SIGKILL wykorzystują SIGSTOP realnego procesu po markerze
wejścia managera Bandit w analizę. To kontrolowane wstrzyknięcie awarii.
Testy nie oceniają naturalnego zawieszenia dowolnego badanego projektu.
Analizowany kod fixture pozostaje danymi.

Starszego dokładnego wyniku 25/478,99 s z 2026-11-19 nie dało się
ponownie potwierdzić z pierwotnych lokalnych surowych logów, które
nie były już dostępne. Jest on wynikiem historycznym w dokumentacji.
Świeże 78/229,70 s daje odrębny, odtwarzalny dowód zakresu.

Lokalny Ruff przeszedł. Wcześniejszy podzbiór lokalny dał
97 passed/48 skipped. To inne, częściowo pokrywające się wykonanie.
Łącznej liczby unikalnych testów nie wyznaczano przez sumowanie tych
wyników.

## 8. Brakujące kontrole i gotowość

| Obszar | Status |
| --- | --- |
| Rdzeń offline 0.41.4 | Technicznie potwierdzony przez main CI i installed checks; wydanie wymaga decyzji właściciela i zamknięcia uzgodnionego P0 projektu |
| Testowa infrastruktura Linux | Gotowa w opisanym środowisku dla własnych fixture i kontrolowanych awarii |
| Hosted combined E2E | BLOCKED, brak odpowiedniej delegacji; osobny runner potrzebny do wymuszania |
| Produkcyjny owner deployment | UNVERIFIED, odrębne konta/usługi, custody i niezależna sesja wymagają odbioru |
| Block-device io.max | BLOCKED, potrzebny zatwierdzony nośnik i kontroler; testowy wyjątek dotyczy tylko ograniczonego tmpfs |
| Awaria/power-loss hosta | UNVERIFIED, szczególnie okno przed rejestracją i odzyskiwanie trwałego stanu |
| Pełny rollback VM/magazynu/czasu | UNVERIFIED, zwykły SQLite nie stanowi zaufanego licznika rollback-resistant |
| Wczesny gate parent-death | UNVERIFIED poza dotychczasowym zakresem SIGKILL |
| Windows scanner handoff | UNVERIFIED, syntetyczny AppContainer nie domyka runtime/scratch/sieci |
| Produkcyjny scanner run | BLOCKED, kod 2 |

Brak produkcyjnego Windows scanner runnera i io.max nie blokuje integracji komponentów
testowych przy bezwarunkowo zamkniętej ścieżce publicznej. Nie nadaje to
jednak prawa do odblokowania produkcyjnego wykonania.

## 9. Zalecana ochrona main

Właściciel powinien ustawić regułę main wymagającą PR, przynajmniej
jednego niezależnego review, rozwiązania rozmów i ponownej akceptacji po
istotnej zmianie. Wymagać aktualnej bazy lub równoważnego merge-queue CI.
Zablokować force push i usuwanie chronionej gałęzi oraz ograniczyć bypass.

Wymagane nazwy checks, zgodne z aktualnym workflow, obejmują
cpython-reference oraz sześć verify dla ubuntu-latest/windows-latest
i Python 3.12/3.13/3.14. Przykładowa pełna nazwa to
`verify (ubuntu-latest, 3.12)`. Przed zapisem konfiguracji należy wskazać
rzeczywiste checks bieżącej aplikacji GitHub Actions, aby uniknąć
oczekiwania na nieistniejący kontekst.

W tym zadaniu ustawienia ani formalne review nie były zmieniane.

## 10. Kolejność integracji i rollback

Historyczna kolejność została już wykonana. Dla przyszłej równoważnej
integracji stosu obowiązuje poniższy plan właściciela.

1. Zamrozić SHA, upewnić się co do stanu main i review.
2. #28 kierować na main, sprawdzić konflikty oraz aktualne checks,
   uzyskać decyzję i scalić.
3. Poczekać na pełne post-merge CI main.
4. Przestawić base #29 na main, ponownie sprawdzić diff, konflikty,
   checks i review, a po merge poczekać na CI.
5. Powtórzyć dla #30 → #31 → #32 → #33. Nie przenosić statusu starej
   bazy na nowy wynik merge.
6. Dopiero po ostatnim zielonym main ustalić decyzję o wydaniu.

W przypadku potwierdzonej regresji przygotować revert PR na aktualnym
main, z pełnym CI i review. Przy odwracaniu całego obecnego stosu
odwracać merge od #33 do #28. Dla obecnych merge commitów semantyką
Git jest revert merge względem pierwszego rodzica (`-m 1`).
Nie przepisywać historii i nie wykonywać force push.

Przed takim rollbackiem zatrzymać kontrolowane procesy testowe,
zachować raporty i tożsamości uruchomień. Nie przywracać zużytych zgód
przez odtworzenie starego ledgera. Kolejna generacja brokera wymaga
nowego klucza/tożsamości i ponownej zgody. Zachować prywatne dane,
nie usuwać cudzych cgroups ani registry o niepotwierdzonej tożsamości.

Ta ocena nie wskazuje obecnie potrzeby automatycznego cofnięcia stosu.
Najbliższy etap projektu to ograniczona stabilizacja z
PROJECT_STATUS_REVIEW, a dalszy odbiór infrastruktury produkcyjnej
pozostaje osobną decyzją zakresu.
