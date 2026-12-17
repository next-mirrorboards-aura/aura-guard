# aura-guard

Strażnik Aury (FW-181, FW-182, FW-184). Stoi przed każdą usługą: sprawdza dzwoniącego
i przekazuje wywołanie usłudze z nagłówkami `Aura-Caller-*`. Jedna binarka strażnika obsługuje
jedną usługę. Decyzje przekroju 1: AF-Q185.

## Przebieg wywołania

Od sprawdzeń najtańszych; ciało strażnik czyta dopiero, gdy wszystko poza nim przeszło.

1. Żądanie to POST bez zapytania: metoda i zapytanie leżą poza podpisem (Connect GET niesie
   wiadomość w zapytaniu). Ścieżka to metoda usługi za strażnikiem (`/<typ>/<metoda>`).
2. Nagłówki `Aura-Delegation` i `Aura-Signature`: po jednym, base64 standardowy z dopełnieniem,
   w postaci kanonicznej (`mirrorboards_chain_sdk::call`).
3. Treść podpisu bez łańcucha i bez kryptografii (`call::screen`): chain-id, cel równy
   tożsamości usługi strażnika (`AURA_GUARD_SERVICE_IDENTITY`), metoda ze ścieżki, SHA-256
   delegacji z nagłówka, czas ±60 s włącznie. Zły podpis w tej postaci nie kosztuje pytania
   łańcucha.
4. Delegacja (FW-103): numer tożsamości z delegacji służy tylko do pytania łańcucha Mirrorboards.
   Strażnik sprawdza podpis i treść kluczem tożsamości z łańcucha, potem pyta o odwołanie. Każde
   pytanie łańcucha ma limit czasu (`AURA_GUARD_CHAIN_TIMEOUT`).
5. Podpis wywołania kluczem z delegacji, na zegarze odczytanym po pytaniach łańcucha.
6. Usługa strażnika na łańcuchu: publiczny wpis usługi tej instalacji i tego typu.
7. Ciało: najwyżej 1 MiB w czasie `AURA_GUARD_BODY_TIMEOUT`, w buforze; strumienie od klienta
   i dwukierunkowe nie przechodzą. Jego SHA-256 musi się zgadzać z podpisem, a okno podpisu
   nie może się skończyć, zanim ciało dojdzie.
8. Pamięć nonce: numer tożsamości i nonce raz w oknie (włącznie z jego końcem). Każda tożsamość
   ma przydział 4096 żywych wpisów; pełny odmawia tylko jej, nie zapomina. Wpisy po terminie
   wypadają z kolejki wygasania przy kolejnych zapisach, bez przeglądania całej pamięci.
   Restart zapomina wszystko.
9. Przekazanie przez h2c: strażnik usuwa nagłówki połączenia (także nazwane w `Connection`),
   `Forwarded`, każdy `X-Forwarded-*` i każdy `Aura-*` od dzwoniącego; nazwę z `_` traktuje jak
   z `-`. Dopisuje `Aura-Caller-Identity`, `Aura-Caller-Namespace`, `Aura-Caller-Delegation`
   i `Aura-Guard-Token`, token, który zna tylko on i usługa (`korea::caller`): bez niego usługa
   nie wierzy nagłówkom dzwoniącego, więc ominięcie strażnika nic nie daje. Ciało i odpowiedź
   (także strumień i trailery) idą bez zmian.

## Odmowy

Każda odmowa ma powód i kod. Komunikat to `<powód>: <szczegół>`. Szczegół nazywa nagłówek
albo regułę, nigdy wartość z żądania. Odpowiedź jest w protokole żądania: gRPC i gRPC-Web
bez ciała, ze statusem w nagłówkach; strumień Connect z ramką końca; wywołanie Connect
ze statusem HTTP kodu i JSON. Typ treści odmowy pochodzi ze stałego zbioru, nigdy wprost
z żądania.

| Powód | Kod |
|---|---|
| `header_missing`, `header_repeated`, `header_invalid` | `unauthenticated` |
| `delegation_invalid`, `delegation_not_yet_valid`, `delegation_expired`, `delegation_revoked` | `unauthenticated` |
| `identity_unknown`, `signature_invalid`, `time_outside_window`, `nonce_used` | `unauthenticated` |
| `target_unknown`, `target_not_here` | `permission_denied` |
| `service_not_here`, `request_not_supported` | `unimplemented` |
| `body_too_large`, `nonce_memory_full` | `resource_exhausted` |
| `body_unreadable` | `invalid_argument` |
| `body_too_slow` | `deadline_exceeded` |
| `chain_unavailable`, `service_unavailable` | `unavailable` |

## Uruchomienie

Koperta `korea_server` (adres, dziennik, zamykanie, `KOREA_SERVER_MAX_STREAMS`), koperta
`korea_caller` (`KOREA_CALLER_GUARD_TOKEN`, ten sam token co w usłudze za strażnikiem) i koperta
`aura_guard`:

| Zmienna | Znaczenie |
|---|---|
| `AURA_GUARD_CHAIN` | adres gRPC węzła łańcucha Mirrorboards, np. `127.0.0.1:9090` |
| `AURA_GUARD_CHAIN_ID` | chain-id łańcucha Mirrorboards |
| `AURA_GUARD_INSTALLATION` | instalacja Aury: chain-id jej aura chaina, np. `aura-localnet` |
| `AURA_GUARD_SERVICE` | adres usługi za strażnikiem (h2c), np. `127.0.0.1:8091` |
| `AURA_GUARD_SERVICE_TYPE` | typ usługi, np. `xboards.echo.v1.Echo` |
| `AURA_GUARD_SERVICE_IDENTITY` | pełna nazwa tożsamości usługi, np. `mania/echo`: jedyny cel, który strażnik przyjmuje |
| `AURA_GUARD_CHAIN_TIMEOUT` | limit czasu jednego pytania łańcucha; domyślnie `5s` |
| `AURA_GUARD_BODY_TIMEOUT` | limit czasu całego ciała żądania; domyślnie `10s` |

Sonda zdrowia `grpc.health.v1.Health` odpowiada strażnik, bez podpisu. Na localnecie strażnika
uruchamia `axmx` i losuje token przy każdym `up`.

## Układ

- `src/check.rs`: sprawdzenie dzwoniącego.
- `src/guard.rs`: serwis `tower_service::Service` dla `korea::server::run_http`, przekazanie.
- `src/ledger.rs`: odczyty łańcucha Mirrorboards (cecha `Ledger`, węzeł gRPC `Node`).
- `src/nonces.rs`: pamięć nonce.
- `src/refusal.rs`: tabela powodów i odpowiedź w protokole żądania.
- `src/main.rs`: proces i koperta.

## Testy

`cargo test -p aura-guard`: prawdziwe echo i atrapa łańcucha w procesie testu. Testy
obejmują przejście w gRPC, gRPC-Web i Connect, `watch --follow` przez strażnika, każdą odmowę,
podmienione nagłówki `Aura-*` i pośredników, kolejność odmów (bez łańcucha i bez czytania ciała
przed sprawdzeniem nagłówków i treści podpisu, nonce wolny po odmowie), limity czasu, przydział
nonce na tożsamość i kształt odmowy na drucie.

Test na localnecie: usługa strażnika `mania/echo` na łańcuchu Mirrorboards (test ją zakłada,
gdy jej nie ma, a `mania` jest wolna albo jego), losowy dzwoniący, delegacja klucza urządzenia,
`Say` i `Watch` przez strażnika z dzwoniącym w echo, odmowy bez podpisu, z cudzym celem i po
odwołaniu klucza:

```
axmx localnet up
cargo test -p aura-guard --test localnet -- --ignored
axmx localnet down
```

Test idzie na własnym świeżym localnecie, jak każdy test localnetu: nie zależy od kolejności
względem innych, a `mania`, którą zakłada stałym kluczem testowym, zostaje na jego localnecie.

Na innych portach niż domyślne: `AXMX_E2E_PORTS=<pierwszy>-<ostatni>` (osiem portów w kolejności
flag `axmx localnet up`, jak w testach e2e axmx); test bierze z niego gRPC Mirrorboards (trzeci)
i strażnika (siódmy).
