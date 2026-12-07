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

Użyj zwykłej aplikacji. W **Nowy audyt** dostępny jest **Przykład wyjaśnienia offline**
na fikcyjnych danych. Klucz nie jest potrzebny do tej symulacji, audytu ani pracy z raportami.

W **Wynikach** zweryfikowanego raportu z obsługiwanymi ustaleniami HTML kliknij
**Wyjaśnij raport…**. Przy pierwszym użyciu wybierz obsługiwany model
`gpt-4.1-mini-2025-04-14` i podaj stawki swojego konta w USD, dzienny budżet i limity.
Zapis do `%USERPROFILE%\.ai-threat-lab\report-explanation.json` odbywa się lokalnie.
Jeśli istniejący plik jest niepoprawny, popraw go zgodnie z polami
`examples/ai-budget.json`, używając własnych stawek i `cache_ttl_seconds` równego `0`.

W osobnym oknie sprawdź podgląd i szacowany koszt. Klucz wpisz lub wklej w zamaskowanym
polu tylko wtedy, gdy chcesz zezwolić na jedno żądanie. Klucz pozostaje poza plikiem
ustawień. Rozliczenie dostawcy może się różnić od lokalnego szacunku.


## Granice

- Brak ustaleń dotyczy wykonanych kontroli. Lokalna analiza nie potwierdza nadawcy, autentyczności wiadomości ani bezpieczeństwa załączników.
- Pasywna kontrola HTTPS w desktopie wymaga zgody i bada jedną odpowiedź. Niepełna lub nieobsługiwana treść HTTP jest oznaczona jako niezbadana. Wynik odróżnia błędy modułów od ukończonej kontroli bez ustaleń.
- W Historii **Integralność** oznacza weryfikację zapisu. Poprawnie zapisany audyt może zawierać błędy modułów. Pakiet audytu nie przechowuje ustawienia języka. Po ponownym otwarciu szczegóły i kolejne eksporty korzystają z języka wybranego w formularzu.
- Demonstracja nie wymaga kluczy dostawców. Podszywanie się na żywo, kampanie ze śledzeniem i aktywacja skanera produkcyjnego pozostają poza zakresem przekazania.

[Zakres dostarczony](DELIVERY_STATUS.md) · [Mapa i weryfikacja](REPOSITORY_REVIEW_2026-12-06.md)
