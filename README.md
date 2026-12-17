# aura-guard

Strażnik Aury (FW-181, FW-182, FW-184). Stoi przed każdą usługą: sprawdza dzwoniącego
i przekazuje wywołanie usłudze z nagłówkami `Aura-Caller-*`. Jedna binarka strażnika obsługuje
jedną usługę. Decyzje przekroju 1: AF-Q185.

## Przebieg wywołania

1. Ścieżka musi być metodą usługi za strażnikiem (`/<typ>/<metoda>`), a ciało mieć najwyżej
   1 MiB. Ciało jest w buforze; strumienie od klienta i dwukierunkowe nie przechodzą.
2. Nagłówki `Aura-Delegation` i `Aura-Signature`: po jednym, base64 standardowy z dopełnieniem,
   w postaci kanonicznej (`mirrorboards_chain_sdk::call`).
3. Delegacja (FW-103): numer tożsamości z delegacji służy tylko do pytania łańcucha Mirrorboards.
   Strażnik sprawdza podpis i treść kluczem tożsamości z łańcucha, potem pyta o odwołanie.
4. Podpis wywołania kluczem z delegacji: chain-id, metoda ze ścieżki, SHA-256 ciała, czas ±60 s.
5. Cel z podpisu: tożsamość na łańcuchu z publicznym wpisem usługi tej instalacji i tego typu.
6. Pamięć nonce: klucz i nonce raz w oknie, 2^16 wpisów. Pełna pamięć odmawia, nie zapomina.
   Restart zapomina wszystko.
7. Przekazanie przez h2c: strażnik usuwa każdy nagłówek `Aura-*` od dzwoniącego, dopisuje
   `Aura-Caller-Identity`, `Aura-Caller-Namespace` i `Aura-Caller-Delegation`. Ciało i odpowiedź
   (także strumień i trailery) idą bez zmian.

## Odmowy

Każda odmowa ma powód i kod. Komunikat to `<powód>: <szczegół>`. Szczegół nazywa nagłówek
albo regułę, nigdy wartość z żądania. Odpowiedź jest w protokole żądania: gRPC i gRPC-Web
bez ciała, ze statusem w nagłówkach; strumień Connect z ramką końca; wywołanie Connect
ze statusem HTTP kodu i JSON.

| Powód | Kod |
|---|---|
| `header_missing`, `header_repeated`, `header_invalid` | `unauthenticated` |
| `delegation_invalid`, `delegation_not_yet_valid`, `delegation_expired`, `delegation_revoked` | `unauthenticated` |
| `identity_unknown`, `signature_invalid`, `time_outside_window`, `nonce_used` | `unauthenticated` |
| `target_unknown`, `target_not_here` | `permission_denied` |
| `service_not_here` | `unimplemented` |
| `body_too_large`, `nonce_memory_full` | `resource_exhausted` |
| `body_unreadable` | `invalid_argument` |
| `chain_unavailable`, `service_unavailable` | `unavailable` |

## Uruchomienie

Koperta `korea_server` (adres, dziennik, zamykanie) i koperta `aura_guard`:

| Zmienna | Znaczenie |
|---|---|
| `AURA_GUARD_CHAIN` | adres gRPC węzła łańcucha Mirrorboards, np. `127.0.0.1:9090` |
| `AURA_GUARD_CHAIN_ID` | chain-id łańcucha Mirrorboards |
| `AURA_GUARD_INSTALLATION` | instalacja Aury: chain-id jej aura chaina, np. `aura-localnet` |
| `AURA_GUARD_SERVICE` | adres usługi za strażnikiem (h2c), np. `127.0.0.1:8091` |
| `AURA_GUARD_SERVICE_TYPE` | typ usługi, np. `xboards.echo.v1.Echo` |

Sonda zdrowia `grpc.health.v1.Health` odpowiada strażnik, bez podpisu. Na localnecie strażnika
uruchamia `axmx`.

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
podmienione nagłówki `Aura-*`, kolejność odmów względem pamięci nonce i kształt odmowy
na drucie.

Test na localnecie: tożsamość i jej usługa `<nazwa>/echo` na łańcuchu Mirrorboards, delegacja
klucza urządzenia, `Say` i `Watch` przez strażnika z dzwoniącym w echo, odmowy bez podpisu,
z cudzym celem i po odwołaniu klucza:

```
axmx localnet up
cargo test -p aura-guard --test localnet -- --ignored
```

Na innych portach niż domyślne: `AXMX_E2E_PORTS=<pierwszy>-<ostatni>` (osiem portów w kolejności
flag `axmx localnet up`, jak w testach e2e axmx); test bierze z niego gRPC Mirrorboards (trzeci)
i strażnika (siódmy).
