# AI Threat Lab — przekazanie na uczelnię

Zweryfikowana wersja 0.41.4 pochodzi z commita `2bbb01329d1fcdcc6b3c7ba4f396090f804ef7d9`. Konsola CLI i opcjonalny pulpit PySide6 korzystają ze wspólnych usług audytu i raportowania. Pierwszą wersję pulpitu przygotował Cerosene. [Pierwotny PR](https://github.com/MatthiasLew/ai-threat-lab/pull/35)

## Windows

Po instalacji uruchom z katalogu głównego repozytorium w PowerShellu:

```powershell
.\.venv\Scripts\ai-threat-lab-desktop.exe
```

Konsolę uruchamia `.\.venv\Scripts\ai-threat-lab.exe`. Do sprawdzenia wersji dodaj `--version`. Jeśli przygotowujesz środowisko od zera, użyj Pythona 3.12–3.14 w katalogu źródeł:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[desktop]"
.\.venv\Scripts\ai-threat-lab-desktop.exe
```

## Demonstracja offline

1. W **Nowy audyt** wybierz **Zapisana wiadomość e-mail**.
2. Kliknij **Zapisz testową wiadomość .eml** i wybierz nową nazwę w lokalnym katalogu. Próbka zawiera stały tekst i adresy `example.invalid`. Funkcja zapisuje plik bez wysyłki i śledzenia.
3. Kliknij **Uruchom audyt**. Dla tej próbki pojawi się **Brak ustaleń w lokalnym pliku .eml**. Wybierz **Zakres i ograniczenia**, aby zobaczyć uwagi o zakresie.
4. Kliknij **Eksportuj raport…** w wynikach i wybierz format oraz nową nazwę. Aby wrócić do zapisanego audytu, przejdź do **Historii**, zaznacz przebieg i kliknij **Otwórz wyniki**.

Na Lenovo przebieg przeszedł w zainstalowanym GUI poza ekranem. Test repozytorium blokuje połączenia i sprawdza, czy plik po analizie jest identyczny. [Test zapisu i analizy](../tests/test_desktop_audit.py#L326-L370)

## Wyjaśnienia raportów

Raport powstaje lokalnie. W **Nowy audyt** przycisk **Przykład wyjaśnienia offline**
pokazuje gotową symulację na fikcyjnych danych. Klucz dostawcy jest potrzebny do
opcjonalnego żądania wyjaśnienia. Zapis próbki EML, audyt lokalny i raport działają bez niego.

W **Wynikach** kliknij **Ustawienia wyjaśnień** albo rozpocznij od **Wyjaśnij raport…**
na zweryfikowanym raporcie z obsługiwanymi ustaleniami HTML. Wybierz dostawcę i identyfikator
modelu. Wpisz stawki konta za milion tokenów wejścia i wyjścia w USD, dzienny budżet
oraz limity. Zmiana modelu wymaga ponownego wpisania stawek.

| Dostawca | Obsługiwane identyfikatory | Plik w katalogu `%USERPROFILE%\.ai-threat-lab` |
| --- | --- | --- |
| OpenAI | `gpt-4.1-mini-2025-04-14` (dotychczasowy), `gpt-5.4-mini` | `report-explanation.json` |
| Google Gemini Developer API | `gemini-3.5-flash-lite`, `gemini-3.6-flash` | `report-explanation-gemini.json` |
| Anthropic Claude | `claude-haiku-5-5`, `claude-sonnet-4-6` | `report-explanation-claude.json` |

Istniejący plik OpenAI ładuje się jako ustawienia OpenAI. Jeśli zapisano kilka
konfiguracji, wybierz dostawcę dla danego wyjaśnienia. Formularz zapisuje tylko
ustawienia wybranego dostawcy. Uszkodzony plik można poprawić zgodnie z polami
`examples/ai-budget.json`, ze stawkami własnego konta i `cache_ttl_seconds` równym `0`.

Okno zgody pokazuje dostawcę, adres HTTPS, treść jednego żądania i lokalny szacunek
kosztu. Wpisz lub wklej klucz tego dostawcy w zamaskowanym polu, gdy chcesz wysłać
żądanie. Klucz pozostaje poza plikiem ustawień. Dzienny rejestr żądań i wydatków jest
wspólny dla dostawców. W rejestrze Gemini tokeny myślenia liczą się jako tokeny wyjścia,
a Claude raportuje łączną liczbę tokenów wyjścia. Po błędzie z niepotwierdzonym użyciem
pozostaje lokalna rezerwacja. Szacunki zależą od podanych stawek, a rzeczywiste
rozliczenie i dostępność modeli zależą od dostawcy i konta.

Gdy wyjaśnienie się nie powiedzie, **Więcej informacji** pokazuje etap, stan próby i
potwierdzony kod HTTP, jeśli jest dostępny. Panel podaje stan lokalnej rezerwacji,
gdy udało się go potwierdzić. Aplikacja nie ponawia żądania automatycznie.

## Granice

- Brak ustaleń dotyczy wykonanych kontroli. Lokalna analiza nie potwierdza nadawcy, autentyczności wiadomości ani bezpieczeństwa załączników.
- Pasywna kontrola HTTPS w desktopie wymaga zgody i bada jedną odpowiedź. Niepełna lub nieobsługiwana treść HTTP jest oznaczona jako niezbadana. Wynik odróżnia błędy modułów od ukończonej kontroli bez ustaleń.
- W Historii **Integralność** oznacza weryfikację zapisu. Poprawnie zapisany audyt może zawierać błędy modułów. Pakiet audytu nie przechowuje ustawienia języka. Po ponownym otwarciu szczegóły i kolejne eksporty korzystają z języka wybranego w formularzu.
- Demonstracja nie wymaga kluczy dostawców. Podszywanie się na żywo, kampanie ze śledzeniem i aktywacja skanera produkcyjnego pozostają poza zakresem przekazania.

[Zakres dostarczony](DELIVERY_STATUS.md) · [Mapa i weryfikacja](REPOSITORY_REVIEW_2026-12-06.md)
