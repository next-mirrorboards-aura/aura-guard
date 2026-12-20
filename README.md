# aura-guard

Strażnik Aury (FW-181, FW-182, FW-184). Stoi przed każdą usługą: sprawdza dzwoniącego
i przekazuje wywołanie usłudze z nagłówkami `Aura-Caller-*`. Jedna binarka strażnika obsługuje
jedną usługę. Decyzje przekroju 1: AF-Q185.

## Co strażnik sprawdza sam i komu ufa

Stan łańcucha Mirrorboards (tożsamości, nazwy, odwołania delegacji) strażnik czyta z kopii
nagłówków Mirrorboards w aurze (FW-11, moduł `mirrorlink`):

- **Węzeł aury instalacji**: strażnik **ufa** tylko jego nagłówkowi L z CometBFT RPC
  (`AURA_GUARD_AURA_RPC`, `GET /commit`, odpowiedź najwyżej 1 MiB): chain-id instalacji, wysokość,
  czas i AppHash. To świadome do czasu lekkiego klienta aury, który sprawdzi podpisy tego samego
  nagłówka. Bieżący korzeń Mirrorboards z przypięciem (rekord `CurrentRoot` modułu `mirrorlink`,
  zapisywany przez EndBlocker aury tylko przy zmianie) strażnik bierze przez gRPC
  (`AURA_GUARD_AURA`, odpowiedź najwyżej 64 KiB) z dowodem ICS23 z wysokości L−1 i sprawdza go
  AppHashem nagłówka L. Dowód braku rekordu znaczy, że aura nie ma aktywnego klienta.
- **Węzeł Mirrorboards** (`AURA_GUARD_CHAIN`): strażnik mu **nie ufa**. Bierze z niego tylko
  wpisy magazynu tożsamości z dowodem ICS23 (zapytanie ABCI z `prove` na wysokości H−1)
  i sprawdza każdy dowód obecności albo nieobecności korzeniem nagłówka H z aury
  (`mirrorboards_chain_sdk::proof`). Wpis bez dobrego dowodu to `chain_unavailable`
  z ostrzeżeniem w dzienniku. Węzeł, który kłamie, nie obciąża strażnika bez granic: odpowiedź
  ma najwyżej 64 KiB, ścieżka dowodu najwyżej 64 operacje (`too_deep` przed liczeniem skrótów),
  dowody liczą się w `spawn_blocking`, poza wątkami asynchronicznymi, a napisy węzła idą do
  dziennika przycięte i bez znaków sterujących. O tożsamość o numerze z delegacji (niesprawdzonej
  przed podpisem) strażnik pyta węzeł tylko wtedy, gdy numer jest mniejszy niż następny wolny numer
  z dowodem; ten odczyt jest jeden na korzeń, więc dowolne numery nie wymuszają odczytu na numer.

Sam strażnik sprawdza też:

- nagłówek aury: jest z instalacji `AURA_GUARD_INSTALLATION` i ma wysokość pod sobą;
- przypięcie z rekordu: jest, jest klientem łańcucha `AURA_GUARD_CHAIN_ID` i ma limit wieku;
- wiek obu nagłówków, aury i Mirrorboards, **swoim zegarem**: korzeń, którego któryś nagłówek
  jest starszy niż `max_age_seconds` z przypięcia albo z czasem dalej niż 20 s w przyszłości
  (`max_clock_drift` klienta, `aura_chain_sdk::mirrorlink::expires`), nie służy. Rekord mówi
  tylko, że klient był aktywny w bloku L−1, więc gdy aura stoi, korzeń kończy życie z wiekiem jej
  ostatniego nagłówka. Limit dla nagłówka aury jest tymczasowo limitem z przypięcia, do decyzji
  AF-Q232;
- życie korzenia także na zegarze monotonicznym od pobrania: zegar strażnika cofnięty po
  pobraniu nie wydłuża życia korzenia;
- jedną wysokość na wywołanie: tożsamość dzwoniącego, odwołanie jego klucza i wpis usługi
  strażnika pochodzą z jednego korzenia, który żyje także po sprawdzeniu dowodu i po przyjściu
  ciała (korzeń, który przekroczył limit wieku w czasie wywołania, to `chain_unavailable`);
- wysokość nagłówka aury nie cofa się, a korzeń tego samego klienta też nie; nowy klient
  (po odpięciu i przypięciu) zaczyna od swojej.

Korzeń pobiera tylko zadanie w tle, co `AURA_GUARD_ROOT_REFRESH` (domyślnie 3 s, odstęp updatera
kopii; odstęp na zegarze monotonicznym, każde pobranie najwyżej `AURA_GUARD_CHAIN_TIMEOUT`).
Wywołania nigdy go nie pobierają, więc koszt aury nie zależy od dzwoniących: biorą ostatni
korzeń, dopóki nie minie `czas nagłówka + max_age_seconds` (wcześniejszego z nagłówków aury
i Mirrorboards) według zegara strażnika. Odczyty sprawdzone na korzeniu żyją razem z nim
(najwyżej 4096 na korzeń). Odwołanie delegacji działa więc po bloku z odwołaniem, jego nagłówku
w kopii, bloku aury z nowym rekordem i odświeżeniu korzenia: na localnecie po kilku sekundach.
Gdy kopia albo aura stoi albo węzeł aury nie odpowiada, strażnik odpowiada z ostatniego korzenia
do limitu wieku, a potem odmawia `chain_unavailable`; przed pierwszym pobraniem też odmawia. Gdy
aura **udowodni** stan bez korzenia (klient zamrożony, wygasły albo odpięty, przypięcie innego
łańcucha albo bez limitu wieku), ostatni korzeń kończy życie od razu, także dla wywołań w locie.
Koniec zadania odświeżania (panika) kończy proces strażnika.

## Widok strażnika

Pod swoim adresem strażnik odpowiada sam na `aura.guard.v1.Guard/View` (`aura-chain-sdk`), w każdym
protokole, bez podpisu i bez przydziałów: chain-id aury i Mirrorboards, wysokość stanu aury, z którego
ma bieżący korzeń, wysokość stanu Mirrorboards, który tym korzeniem czyta, i czas nagłówka tego
korzenia. To jawne wysokości bez treści stanu, z pamięci strażnika: pytanie nie idzie do węzłów.
Bez żywego korzenia odpowiedź to Unavailable z powodem. Ciało pytania ma najwyżej 64 bajty.
`x` czeka na ten widok po zapisie wpisu, zamiast zgadywać opóźnienie strażnika. Usługa za
strażnikiem nie może mieć typu `aura.guard.v1.Guard`: koperta z takim typem nie wstaje.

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
4. Nonce z treści i numer tożsamości z delegacji w pamięci nonce, bez zapisu: powtórka ważnego
   wywołania odpada bez łańcucha i bez ciała.
5. Delegacja (FW-103): numer tożsamości z delegacji służy tylko do pytania łańcucha Mirrorboards.
   Wszystkie pytania łańcucha jednego wywołania idą przez jeden widok kopii (jedna wysokość).
   Strażnik sprawdza podpis i treść delegacji kluczem tożsamości z łańcucha, zaraz potem podpis
   wywołania kluczem z delegacji, dopiero wtedy pyta o odwołanie; po nim, na świeżym zegarze,
   jeszcze okres delegacji i okno wywołania. Każde pytanie łańcucha ma limit czasu
   (`AURA_GUARD_CHAIN_TIMEOUT`).
6. Usługa strażnika na łańcuchu: publiczny wpis usługi tej instalacji i tego typu. Odpowiedź
   węzła o innej tożsamości, niż o którą strażnik pytał (inny numer z delegacji, inna nazwa
   usługi), to `chain_unavailable`: łańcuchowi nie można wtedy wierzyć.
7. Miejsce wywołania w locie: przydział tożsamości (`AURA_GUARD_CALLS_PER_IDENTITY`) i limit
   strażnika (`AURA_GUARD_MAX_CALLS`). Bez miejsca odmowa od razu (`calls_exhausted`), zamiast
   kolejki do usługi. Miejsce trzyma czytanie ciała, przekazanie i cała odpowiedź, także
   strumień `watch --follow`; wraca, gdy odpowiedź się skończy albo klient ją porzuci. Limit
   strażnika nie może być większy niż limit strumieni usługi na połączeniu strażnika
   (`KOREA_SERVER_MAX_STREAMS` usługi): strażnik ma do niej jedno połączenie HTTP/2.
8. Ciało: przed czytaniem strażnik rezerwuje jego bajty, tyle, ile zapowiada `Content-Length`,
   a bez niego 1 MiB (`Content-Length` ponad 1 MiB to od razu `body_too_large`). Rezerwacja
   mieści się w przydziale tożsamości (8 MiB) i w limicie strażnika (32 MiB); bez miejsca
   `bodies_exhausted`, więc jedna tożsamość z wolnymi ciałami nie blokuje innych. Bajty wracają,
   gdy usługa weźmie ciało, a nie dopiero z jej odpowiedzią. Ciało ma najwyżej zarezerwowane
   bajty i dochodzi w czasie `AURA_GUARD_BODY_TIMEOUT`, w buforze;
   strumienie od klienta i dwukierunkowe nie przechodzą. Jego SHA-256 musi się zgadzać
   z podpisem, a okno podpisu i okres delegacji nie mogą się skończyć, zanim ciało dojdzie.
9. Pamięć nonce: numer tożsamości i nonce raz w oknie (włącznie z jego końcem). Każda tożsamość
   ma przydział 4096 żywych wpisów; pełny odmawia tylko jej, nie zapomina. Wpisy po terminie
   wypadają z kolejki wygasania przy kolejnych zapisach, bez przeglądania całej pamięci.
   Restart zapomina wszystko.
10. Przekazanie przez h2c, z odpowiedzią usługi (nagłówkami) w limicie czasu. Strumień Connect
    (typ treści `application/connect+…`) ma `AURA_GUARD_STREAM_TIMEOUT`: usługa otwiera
    strumień od razu, a potem trwa on dowolnie. Każde inne wywołanie ma
    `AURA_GUARD_UNARY_TIMEOUT`: w Connect i gRPC nagłówki odpowiedzi bez strumienia przychodzą
    z całą odpowiedzią, więc to limit całej akcji. W gRPC i gRPC-Web nagłówki nie mówią, czy
    akcja jest strumieniem, a strażnik nie zna akcji, więc dostają limit unary.
    Strażnik usuwa nagłówki połączenia (także nazwane w `Connection`), `Forwarded`, każdy
    `X-Forwarded-*` i każdy `Aura-*` od dzwoniącego; nazwę z `_` traktuje jak z `-`. Dopisuje
    `Aura-Caller-Identity`, `Aura-Caller-Namespace`, `Aura-Caller-Delegation`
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
| `body_too_large`, `nonce_memory_full`, `calls_exhausted`, `bodies_exhausted` | `resource_exhausted` |
| `body_unreadable` | `invalid_argument` |
| `body_too_slow` | `deadline_exceeded` |
| `chain_unavailable`, `service_unavailable` | `unavailable` |

## Uruchomienie

Koperta `korea_server` (adres, dziennik, zamykanie, `KOREA_SERVER_MAX_STREAMS`), koperta
`korea_caller` (`KOREA_CALLER_GUARD_TOKEN`, ten sam token co w usłudze za strażnikiem) i koperta
`aura_guard`:

| Zmienna | Znaczenie |
|---|---|
| `AURA_GUARD_AURA` | adres gRPC węzła aury instalacji z bieżącym korzeniem Mirrorboards z dowodem, np. `127.0.0.1:9190` |
| `AURA_GUARD_AURA_RPC` | adres CometBFT RPC tego samego węzła aury, np. `127.0.0.1:26757`: nagłówek, któremu strażnik ufa; podany wprost |
| `AURA_GUARD_CHAIN` | adres gRPC węzła łańcucha Mirrorboards z wpisami z dowodem, np. `127.0.0.1:9090`; strażnik mu nie ufa |
| `AURA_GUARD_CHAIN_ID` | chain-id łańcucha Mirrorboards |
| `AURA_GUARD_INSTALLATION` | instalacja Aury: chain-id jej aura chaina, np. `aura-localnet` |
| `AURA_GUARD_SERVICE` | adres usługi za strażnikiem (h2c), np. `127.0.0.1:8091` |
| `AURA_GUARD_SERVICE_TYPE` | typ usługi, np. `xboards.echo.v1.Echo` |
| `AURA_GUARD_SERVICE_IDENTITY` | pełna nazwa tożsamości usługi, np. `mania/echo`: jedyny cel, który strażnik przyjmuje |
| `AURA_GUARD_CHAIN_TIMEOUT` | limit czasu jednego pytania łańcucha; domyślnie `5s` |
| `AURA_GUARD_ROOT_REFRESH` | odstęp pobrań korzenia z aury w tle; domyślnie `3s` |
| `AURA_GUARD_BODY_TIMEOUT` | limit czasu całego ciała żądania; domyślnie `10s` |
| `AURA_GUARD_STREAM_TIMEOUT` | limit czasu na otwarcie strumienia Connect (nagłówki odpowiedzi usługi); domyślnie `10s` |
| `AURA_GUARD_UNARY_TIMEOUT` | limit czasu na odpowiedź usługi na każde inne wywołanie, czyli całą akcję; domyślnie `5m` |
| `AURA_GUARD_MAX_CALLS` | limit wywołań w locie strażnika, nie większy niż `KOREA_SERVER_MAX_STREAMS` usługi; domyślnie `128` |
| `AURA_GUARD_CALLS_PER_IDENTITY` | przydział wywołań w locie jednej tożsamości, nie większy niż `AURA_GUARD_MAX_CALLS` (inaczej strażnik nie wstaje i mówi dlaczego); domyślnie `32` |

Sonda zdrowia `grpc.health.v1.Health` odpowiada strażnik, bez podpisu. Na localnecie strażnika
uruchamia `axmx` i losuje token przy każdym `up`.

## Układ

- `src/quota.rs`: przydziały w locie (wywołania i bajty ciał) na tożsamość i dla strażnika.
- `src/check.rs`: sprawdzenie dzwoniącego.
- `src/guard.rs`: serwis `tower_service::Service` dla `korea::server::run_http`, przekazanie
  i widok strażnika (`aura.guard.v1.Guard`).
- `src/ledger.rs`: stan łańcucha Mirrorboards z kopii w aurze (cechy `Ledger` i `View`,
  `ProvenLedger` nad węzłem aury `AuraNode` i węzłem Mirrorboards `MirrorboardsNode`).
- `src/nonces.rs`: pamięć nonce.
- `src/refusal.rs`: tabela powodów i odpowiedź w protokole żądania.
- `src/main.rs`: proces i koperta.

## Testy

`cargo test -p aura-guard`: prawdziwe echo i atrapa łańcucha w procesie testu. Testy
`tests/ledger.rs` sprawdzają `ProvenLedger` na prawdziwych dowodach magazynu Cosmos SDK
z wektorów `mirrorboards-chain-sdk` (`testdata/proof/vectors.json`): wpisy z dowodem, wpis,
którego dowód nie dowodzi (zmieniona wartość, ukryte odwołanie, inny klucz, korzeń innej
wysokości, ścieżka ponad limit głębokości), wiek nagłówka zegarem strażnika na granicach limitu
i dryfu, koniec widoku po limicie (także odczytu, który trwał za długo), życie korzenia
i odczytów, jedna wysokość widoku, warunki przypięcia, numer spoza łańcucha za jeden odczyt na
korzeń, korzeń, który się nie cofa, i jedno pobranie przy współbieżnych widokach. Pozostałe testy
obejmują przejście w gRPC, gRPC-Web i Connect, `watch --follow` przez strażnika, każdą odmowę,
podmienione nagłówki `Aura-*` i pośredników, kolejność odmów (bez łańcucha i bez czytania ciała
przed sprawdzeniem nagłówków i treści podpisu, powtórka bez łańcucha i ciała, podpis wywołania
przed pytaniem o odwołanie, nonce wolny po odmowie), limity czasu (łańcuch, ciało, usługa),
koniec okna i delegacji w trakcie ciała, limity wywołań w locie (129. obserwator `watch
--follow` dostaje szybką odmowę, a po zamknięciu jednego strumienia wywołanie przechodzi),
limit ciał w locie, przydział nonce na tożsamość i kształt odmowy na drucie.

Test na localnecie: usługa strażnika `mania/echo` na łańcuchu Mirrorboards (test ją zakłada,
gdy jej nie ma, a `mania` jest wolna albo jego), losowy dzwoniący, delegacja klucza urządzenia,
`Say` i `Watch` przez strażnika z dzwoniącym w echo, odmowy bez podpisu, z cudzym celem i po
odwołaniu klucza. Nową tożsamość i odwołanie strażnik widzi, gdy ich blok dojdzie do kopii,
więc test czeka na nie najwyżej 30 s. Odmowę przy nieświeżej kopii, gdy węzeł Mirrorboards
działa, sprawdza e2e axmx (`mirrorlink_test.go`).

```
axmx localnet up
cargo test -p aura-guard --test localnet -- --ignored
axmx localnet down
```

Test idzie na własnym świeżym localnecie, jak każdy test localnetu: nie zależy od kolejności
względem innych, a `mania`, którą zakłada stałym kluczem testowym, zostaje na jego localnecie.

Na innych portach niż domyślne: `AXMX_E2E_PORTS=<pierwszy>-<ostatni>` (jeden zakres szesnastu
portów, pierwsze dziesięć w kolejności flag `axmx localnet up`, jak w testach e2e axmx); test bierze
z niego gRPC Mirrorboards (trzeci) i strażnika (siódmy).
