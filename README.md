# aura-guard

Strażnik Aury (FW-181, FW-182, FW-184). Stoi przed każdą usługą: sprawdza dzwoniącego
i przekazuje wywołanie usłudze z nagłówkami `Aura-Caller-*`. Jedna binarka strażnika obsługuje
jedną usługę. Decyzje przekroju 1: AF-Q185.

## Co strażnik sprawdza sam i komu ufa

Stan łańcucha Mirrorboards (tożsamości, nazwy, odwołania delegacji) strażnik czyta z kopii
nagłówków Mirrorboards w aurze (FW-11, moduł `mirrorlink`):

- **Węzeł aury instalacji**: strażnik mu **nie ufa**. Nagłówek aury L (chain-id instalacji,
  wysokość, czas i AppHash) daje ledgerowi lekki klient strażnika, który sprawdza go podpisami
  walidatorów od punktu kontrolnego instalacji (sekcja „Lekki klient aury”, FW-296). Bieżący
  korzeń Mirrorboards z przypięciem (rekord `CurrentRoot` modułu `mirrorlink`,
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
  ostatniego nagłówka. Limit dla nagłówka aury to ten sam limit instalacji z przypięcia
  (FW-283, FW-11);
- życie korzenia także na zegarze monotonicznym od pobrania: zegar strażnika cofnięty po
  pobraniu nie wydłuża życia korzenia;
- jedną wysokość na wywołanie: tożsamość dzwoniącego, odwołanie jego klucza i wpis usługi
  strażnika pochodzą z jednego korzenia, który żyje także po sprawdzeniu dowodu i po przyjściu
  ciała (korzeń, który przekroczył limit wieku w czasie wywołania, to `chain_unavailable`);
- wysokość nagłówka aury nie cofa się, a korzeń tego samego klienta też nie; nowy klient
  (po odpięciu i przypięciu) zaczyna od swojej;
- stan aury migawki (nagłówek − 1) jest co najmniej na progu: najwyższej wysokości stanu
  z dostaw sekretów dla tego strażnika (FW-309, `ledger::Floor`); próg tylko rośnie, a widok
  poniżej niego odmawia (`chain_unavailable`). Odpowiedzi w locie próg nie zamyka.

Korzeń pobiera tylko zadanie w tle, co `AURA_GUARD_ROOT_REFRESH` (domyślnie 3 s, odstęp updatera
kopii; odstęp na zegarze monotonicznym, każde pobranie najwyżej `AURA_GUARD_CHAIN_TIMEOUT`).
Nagłówek lekkiego klienta wyższy niż próg, gdy ostatnia migawka nie żyje albo jest poniżej
progu, budzi pobranie od razu; odstęp liczy się wtedy od nowa, a nagłówki w czasie pobrania dają
jedno następne pobranie.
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

## Lekki klient aury

Lekki klient (`src/trust.rs`, rdzeń `aura_chain_sdk::light` i dostawca bloków
`aura_chain_sdk::comet` z CometBFT RPC `AURA_GUARD_AURA_RPC`) biegnie na własnym wątku z własnym
runtime'em tokio, więc pobieranie, parsowanie i podpisy nie zabierają wątków toru wywołań.
Ledgerowi oddaje najnowszy zaufany nagłówek przez kanał; ledger nigdy nie pyta węzła o nagłówek.
Koniec lekkiego klienta (błąd startu niżej albo panika) kończy proces strażnika.

**Punkt kontrolny** (`AURA_GUARD_CHECKPOINT_HEIGHT`, `AURA_GUARD_CHECKPOINT_HASH`) to nagłówek
aury, od którego strażnik ufa łańcuchowi. W produkcji kopertę strażnika składa `x deploy` (K18)
i wpisuje do niej punkt z konfiguracji instalacji sprawdzonej podpisem operatora (FW-298),
odnawiając go przy każdym renderze koperty. Na localnecie punkt bierze axmx z własnego węzła
przy każdym `up` (najnowszy nagłówek, co najmniej wysokość 3: aura nie dowodzi stanu wysokości 1). Strażnik nigdy nie bierze punktu
od węzła sam.

**Punkt z dostawy** (`checkpoint` w pakiecie sekretów, FW-332) to nowszy nagłówek, który nadawca
dołącza do każdej dostawy. Strażnik nie ufa mu na słowo:
- gdy ma własne zaufanie (plik albo punkt z koperty w okresie zaufania), idzie do wysokości punktu
  zwykłym krokiem lekkiego klienta i porównuje skrót. Inny skrót zatrzymuje go z powodem;
  punkt nie wyżej od własnego zaufania pomija;
- gdy jego własne zaufanie wygasło, wchodzi od punktu z dostawy. Punkt nie może być niżej od punktu
  z koperty ani od wygasłego pliku, a poza localnetem musi mieć podpis operatora instalacji
  (`AURA_GUARD_OPERATOR`). Bez podpisu strażnik nie wstaje (`checkpoint_unsigned`).

**Start** (FW-302):
- zapisany stan tej instalacji (`trust.state` niżej) z tym samym punktem co koperta to punkt
  wejścia: zapisany blok wraca do zaufania po tych samych sprawdzeniach co punkt poza jego
  skrótem (zbiory walidatorów zgodne z nagłówkiem, parametry protokołu, podpisy +2/3, chain-id
  instalacji, czas w okresie zaufania z zapisanego dowodu parametrów staking względem AppHash
  zapisanego bloku), bez pobierania punktu. Tak strażnik wstaje także wtedy, gdy sam punkt wyszedł
  już z okresu zaufania, a stan na h−1 punktu jest przycięty. Zapisany stan, któremu skończył się
  okres, daje ostrzeżenie i wejście od punktu. Taki, który nie przechodzi sprawdzeń bloku albo
  dowodu, strażnik pomija w całości z błędem w dzienniku i wchodzi od punktu.
- inaczej wejście od punktu z koperty: blok punktu z podpisami (skrót równy punktowi, w oknie
  14 dni), potem okres zaufania z dowodu parametrów modułu staking (magazyn `staking`, klucz
  `0x51`) na wysokości h−1 względem AppHash punktu: krótszy z 14 dni i 2/3 okresu odwiązania
  (FW-299). Dopiero wtedy cokolwiek idzie w przód. Punkt poza okresem zaufania bez zapisanego
  stanu z tym punktem zostawia strażnikowi tylko punkt z dostawy; bez niego strażnik staje
  i potrzebny jest nowy punkt od `x deploy`.
- zapisany stan z innym punktem (albo z tym samym, któremu skończył się okres) nie niżej od
  punktu tylko wskazuje wysokość: zwykła aktualizacja od punktu do niej (postęp zostaje między
  próbami), a łańcuch od punktu musi mieć tam zapisany skrót, także na wysokości samego punktu.
  Zapisany stan niżej od punktu niczego nie wnosi. Punkt porównuje się w całości (wysokość
  i skrót).
- Punkt, który nie jest nagłówkiem swojej wysokości, i łańcuch od punktu z innym skrótem niż
  zapisany zatrzymują strażnika z powodem. Brak odpowiedzi węzła albo dowodu (każdy dowód
  parametrów ma termin `AURA_GUARD_LIGHT_TIMEOUT`) to tylko ponowienie.
- Wymagania węzła: przy wejściu od punktu nieprzycięty stan na h−1 punktu, a bloki i zbiory
  walidatorów od punktu w górę dostępne przez CometBFT RPC; przy starcie z zapisanego stanu bloki
  od zapisanej wysokości w górę.

**Odświeżenie** co `AURA_GUARD_ROOT_REFRESH`: wysokość z `/header` węzła (tylko cel, nic
więcej), aktualizacja z bisekcją najwyżej 16 MiB odpowiedzi w terminie
`AURA_GUARD_LIGHT_TIMEOUT`, sprawdzanym przed każdym żądaniem do węzła (każdy przyjęty blok
zostaje; gdy skończy się termin albo budżet, następne odświeżenie celuje we front bisekcji, a nie
od nowa w czubek, więc duże zbiory walidatorów i wolny węzeł też idą naprzód),
potem dowód parametrów staking na L−1 względem AppHash nowego L. Bez tego dowodu L nie idzie do
ledgera, a okres z dowodu obowiązuje następne odświeżenie. Po odmowie podpisów, dowodu albo
limitów odstęp rośnie dwukrotnie do 1 min, a odmowa trafia do dziennika jako ostrzeżenie
(możliwy atak). Gdy zaufany nagłówek jest starszy niż połowa okresu zaufania, dziennik ostrzega.
Zaufanie, które wygasło (aura stoi albo węzeł nie daje bloków dłużej niż okres), kończy lekkiego
klienta: strażnik odmawia odtąd każdego wywołania (`not_serving`) z poleceniem nowego punktu
powyżej ostatniego nagłówka ([Życie strażnika](#życie-strażnika)).

**Stan zaufania** `trust.state` w katalogu stanu (FW-302): etykieta wersji
`aura-guard trust state v4\0`, tag HMAC-SHA256 kluczem stanu nad etykietą
i stanem, potem stan w JSON: instalacja, usługa, najem albo miejsce, punkt z koperty, od którego strażnik zszedł, ostatni
zapisany zaufany blok (nagłówek, commit, zbiór walidatorów i zbiór następny) i dowód parametrów
staking na wysokości o jeden niższej. Przed sprawdzeniem tagu strażnik niczego z pliku nie czyta.
Plik bez ważnego tagu (inny klucz, inna wersja formatu, cudza treść, plik dłuższy niż limit)
strażnik pomija z błędem w dzienniku i wchodzi od punktu; stan innej instalacji pomija
z ostrzeżeniem. Pod tagiem (format v4) leży, czyj to stan: instalacja, usługa i najem komórki
(`AURA_CELL_LEASE`) albo miejsce wspólnej usługi (`AURA_SHARED_PLACE`); stan strażnika innej usługi
albo innego miejsca z tym samym kluczem strażnik
pomija z błędem i wchodzi od punktu. Zapis jest atomowy, co 64 bloki i przy każdej zmianie zbioru walidatorów;
błąd zapisu i stan dłuższy, niż strażnik by otworzył (limit liczony z 1000 walidatorów), to
tylko ostrzeżenie. Zapisany stan starszy niż połowa okresu zaufania daje ostrzeżenie: restart po
końcu okresu potrzebuje nowego punktu. Katalog stanu musi być trwały (nie `emptyDir`), inaczej
restart nie ma z czego wstać i gubi zapadkę.

**Klucz stanu** (32 losowe bajty, sekret `state-key`) należy do jednego strażnika: jest stały
między restartami i zmienia się razem z punktem. Przychodzi tylko pakietem sekretów, który
otwiera komórka, a strażnik dostaje z niego klucz i punkt z dostawy ([Życie strażnika](#życie-strażnika)).
Nowy klucz unieważnia stary plik: strażnik wraca do punktu z koperty i nadpisuje plik przy
pierwszym zapisie. Kto zna klucz, napisze plik, z którego strażnik wstanie,
więc klucz jest korzeniem zaufania równym punktowi. Ani dziennik, ani `Debug` koperty, ani błąd
odczytu klucza nie pokazują jego znaków; klucz leży na stercie i jest czyszczony przy zwolnieniu,
ale wewnętrzny stan HMAC (`hmac` 0.12) i środowisko procesu już nie.

Świadome granice:
- Zegar strażnika cofnięty o mniej niż dryf lekkiego klienta (10 s) przejdzie niezauważony.
  Zegar cofnięty bardziej poniżej czasu zaufanego nagłówka daje odmowę z powodem i ponowienie,
  aż zegar wróci.
- Reset albo rozwidlenie aury z tym samym chain-id przychodzi z nowym punktem, a nowy punkt
  zgodnie z FW-302 z nowym kluczem stanu. Stary plik nie ma wtedy ważnego tagu, więc strażnik go
  pomija i wchodzi od nowego punktu: plik nie wykrywa resetu, a to, że nowy punkt należy do
  właściwej aury, poręcza operator podpisem konfiguracji (FW-298). Tylko gdy klucza nie zmieniono,
  stary plik wskazuje wysokość: strażnik nie wstanie (łańcuch od punktu przeczy zapisanemu albo
  jest niższy niż zapisany stan, wtedy ponawia z powodem). Operator usuwa wtedy `trust.state`
  i `ratchet.json` po sprawdzeniu, że nowa aura jest tą, której strażnik ma służyć, albo daje nowy
  klucz stanu.
- Dostawca trzyma plik stanu poza komórką (FW-305): może oddać najwyżej starszy prawdziwy plik
  albo żaden. Starszy plik z tym samym punktem to wejście z wcześniejszego zaufanego bloku, który
  musi być wciąż w okresie zaufania.
- Zapadka (`ratchet.json`) nie ma tagu: katalog stanu daje jej tylko dostępność, a nie zaufanie.

## Bramka polityki usługi

Usługa za strażnikiem wpuszcza tylko tych, których wpuszcza polityka, którą sama przypięła w aurze
(KP3; FW-249, FW-256, FW-282). Bez ważnej przypiętej polityki strażnik odmawia każdemu.
Bramkę liczy zadanie w tle razem z korzeniem, z tych samych wysokości, i publikuje je naraz, więc
żadne wywołanie nie widzi nowego korzenia ze starą bramką ani odwrotnie:

0. wpis typu usługi w wersji `AURA_GUARD_CATALOG_VERSION` w magazynie `catalog` aury
   z dowodem (FW-311), przeczytany do pierwszego znalezienia i potem zapamiętany (wpis katalogu
   się nie zmienia). Odpowiedź z nim może mieć 528 KiB zamiast 64 KiB, więc jej odczyt bierze 13
   z 32 miejsc na odczyty łańcuchów. Bez niego bramka nie jest gotowa, a wywołanie dostaje
   `no_catalog_entry` z typem i wersją oraz z wersją w nagłówku `aura-catalog-version`;
1. tożsamość usługi (`AURA_GUARD_SERVICE_IDENTITY`) z dowodem z Mirrorboards: numer, właściciel,
   klucz; usługa najwyższego poziomu nie ma przestrzeni, do której należałaby jej polityka;
2. przypięcie usługi w magazynie `catalog` aury z dowodem z L−1: przypięta polityka, łańcuch
   Mirrorboards strażnika, klient mirrorlink bieżącego korzenia i bieżący klucz usługi;
3. głowa przypiętej polityki w magazynie `policy`: wersja różna od 0, właściciel równy przestrzeni
   usługi, 32-bajtowy skrót;
4. treść, raz na głowę (i raz po starcie), także gdy jej wynik to odmowa: SHA-256 równy skrótowi
   z głowy, dokładnie jedna polityka czytelna dla `aura-policy`, z tym samym numerem,
   właścicielem i wersją. Odpowiedź węzła z treścią ma
   osobny limit 160 KiB: dowód treści niesie jej bajty drugi raz (największa polityka to 64 KiB
   wartości i 65 825 bajtów dowodu, wektory `aura-chain-sdk/testdata/policy/proofs.json`).

Błąd węzła albo dowodu nie jest faktem: odrzuca całe odświeżenie, a ostatni korzeń z bramką
służy do swojego końca, jak przy odwołaniach. Fakt udowodniony, który bramki nie otwiera
(brak przypięcia, odpięcie, inny klucz, klient albo łańcuch, wersja 0, zły skrót, nieczytelna
treść, cofnięcie), działa od razu w nowej migawce. Każda zmiana stanu bramki podnosi jej epokę,
także pierwsza migawka po okresie bez żywej migawki.

### Wiązanie usługi

Obok bramki każda migawka niesie wiązanie usługi z najmem (FW-316, K18.6): wpis
`aura_chain_sdk::binding::key(usługa)` w magazynie `catalog` aury z dowodem z tej samej wysokości
co przypięcie, sprawdzony bieżącym kluczem tożsamości usługi i łańcuchem Mirrorboards strażnika
z tego samego korzenia (`Binding::serving`). Wiązanie wskazuje tego strażnika (`Bound::Ours`),
gdy ma jego najem (`AURA_CELL_LEASE`), jego usługę manifestu (`AURA_CELL_MANIFEST_SERVICE`) i skrót
jego konfiguracji, a u strażnika wspólnej usługi jego miejsce, adres, klucz pieczętowania i skrót;
każde inne (inny najem, usługa manifestu albo konfiguracja, odwołanie, inny
klucz, inny łańcuch, brak wiązania, wpis nieczytelny) to fakt, który działa od razu. Błąd węzła
albo dowodu wiązania to błąd odświeżenia, jak przy bramce. Bez tożsamości usługi strażnik wiązania
nie ocenia, a dawne wiązanie nie obowiązuje. Zmiana wiązania podnosi epokę bramki.

Zapadka trzyma najwyższe wiązanie usługi (licznik i SHA-256 udowodnionej wartości): niższy
licznik, dowód braku po wiązaniu i inna treść tego samego licznika to stan cofnięty, nie
wiązanie gdzie indziej. Stan, który zamyka (wiązanie nie z tym strażnikiem), wchodzi także bez
zapisu zapadki; nowe wiązanie z tym strażnikiem czeka na zapis.

Drogę od udowodnionych bajtów do bramki gotowej albo niegotowej (wpis katalogu, przypięcie,
głowa, treść, w tej kolejności) i ocenę wywołania strażnik bierze z `aura_policy::pinned`
(`pinned::ready`, `pinned::admits`), tej samej drogi, której ma użyć `x` przed zapisem wpisu
zasobu, by wiedzieć, czy strażnik wpuści właściciela. Strażnik daje drodze bajty z dowodem,
zapadkę i pamięć treści; zapadka zostaje w strażniku.
Wywołanie ocenia jedna kratka `aura-policy` jako `call` metody ze ścieżki żądania,
bez żadnej normalizacji: ścieżka spoza składni FW-277 to odmowa, a strażnik przekazuje usłudze tę samą
ścieżkę, którą ocenił. Ocena idzie po usłudze na łańcuchu, przed miejscem wywołania i ciałem.
Strażnik nie zna ról dzwoniącego w obiektach usługi (do KP6), więc ocenia z rolami nieznanymi:
zgoda dla roli nie wpuszcza nikogo, a zakaz dla roli zatrzymuje każdego. Bez przypiętej polityki
odmowa to `policy_unavailable` (`failed_precondition`: ponowienie nic nie da, dopóki usługa nie
przypnie polityki), polityka, która nie wpuszcza, to `policy_denied`. Odmowy i dziennik nie niosą
numeru ani treści polityki.

### Odpowiedzi w locie

Bramka obowiązuje też odpowiedzi, które już płyną (FW-262). Każde przekazywane wywołanie ma wpis
w rejestrze z faktami oceny (usługa, dzwoniący, ścieżka) i epoką bramki, na której przeszło.
Wpis powstaje przed przekazaniem usłudze, pod tą samą blokadą co ponowna ocena: wywołanie
ocenione na innej epoce niż bieżąca (bramka zmieniła się w trakcie ciała) rejestr ocenia od razu,
a takie, które już nie przechodzi, nie dochodzi do usługi. Pod tą samą blokadą porównuje migawkę, na
której strażnik sprawdził klucz dzwoniącego, z bieżącą: na innej klucz jest sprawdzany jeszcze raz,
zanim wywołanie wejdzie. Rejestr ocenia wszystkie wpisy od nowa
przy każdej nowej epoce, przy stanie bez korzenia i w chwili końca życia migawki (zegar
monotoniczny, a co sekundę także zegar strażnika). Odpowiedź, która już nie przechodzi, dostaje
werdykt: `policy_denied` albo `policy_unavailable`, a bez żywej migawki `chain_unavailable`, jak
przy nowym wywołaniu (polityka za stara to odmowa, FW-256; stan aury za stary zamyka otwarte
strumienie, FW-283; decyzja w jednym miejscu rejestru). Odpowiedzi żyją tylko w obsłudze:
przejście strażnika w odmowę zamyka od razu każdą z `not_serving`, a poza obsługą rejestr nie
wpisuje nowych.
Utrata wiązania (stan `Unbound`, nowa instancja strażnika albo migawka, której wiązanie nie
wskazuje instancji wywołania) kończy strumienie w toku odmową `moved` (`aborted`: strumień mógł
już zrobić swoje), a wywołania Connect bez strumienia kończą się normalnie. Strumieniem jest
każde wywołanie poza wywołaniem Connect bez strumienia: w gRPC i gRPC-Web strażnik nie odróżnia
metody unarnej od strumienia. Nowe wywołanie wchodzi do rejestru tylko z instancją i wiązaniem
bieżącej obsługi (inaczej `other_guard`).
Werdykt w trakcie czekania na nagłówki usługi kończy wywołanie odmową od razu.

Klucz dzwoniącego też może stracić ważność w trakcie odpowiedzi. Na każdej nowej migawce rejestr
pyta łańcuchy, raz na klucz, o to samo co przy wejściu wywołania (`src/caller.rs`): czy klucz
delegacji nie jest odwołany, czy tożsamość ma dalej klucz, który podpisał delegację, a przy usłudze
także czy działa ona dalej w najmie albo miejscu z delegacji. Zły klucz kończy wszystkie swoje
odpowiedzi tą samą odmową, którą dostałoby nowe wywołanie. Koniec okresu delegacji urządzenia nie
zmienia nic na łańcuchu, więc pilnuje go zegar strażnika: odpowiedź kończy się `delegation_expired`
najpóźniej po 1 s. Gdy łańcuch nie odpowie, odpowiedź żyje
najwyżej do końca życia ostatniej migawki, na której klucz był dobry, i kończy się
`chain_unavailable`. Nowe wywołania na to sprawdzenie nie czekają.

Werdykt budzi ciało odpowiedzi, także strumienia bezczynnego. Łagodny koniec: strażnik kończy
bieżącą wiadomość usługi, nowej już nie przekazuje i dopisuje własny koniec z błędem (Connect:
wiadomość końca strumienia, gRPC: trailery, gRPC-Web: wiadomość trailerów; bez kompresji).
Strażnik nie dekoduje wiadomości, śledzi tylko koperty, a niepełny nagłówek koperty (najwyżej
4 bajty) zatrzymuje, aż przyjdzie cały. Twarde cięcie (RST_STREAM w HTTP/2), gdy łagodny koniec
nie jest możliwy: bieżąca wiadomość ma po werdykcie więcej niż 64 KiB albo nie kończy się
w 1 s; strumień usługi stracił porządek (trailery HTTP w złym miejscu); odpowiedź nie jest strumieniem rodziny wywołania (wywołanie Connect bez
strumienia, inny typ treści, status inny niż 200, kompresja całego ciała) albo jest
w `application/grpc-web-text`; strumień usługi kończy się w środku nagłówka koperty. Werdykt,
który przychodzi, gdy ramka usługi jest w drodze, obowiązuje już tę ramkę: z niej przechodzi
tylko reszta bieżącej wiadomości.

Strumień, który strażnik może skończyć sam, nie niesie `content-length` usługi (łagodny koniec
zmienia długość). Odpowiedź już cała, np. gRPC Trailers-Only ze statusem w nagłówkach, kończy
się w nagłówkach i nie dostaje dopisanego ciała. Dzwoniący, który po werdykcie nie odbiera
odpowiedzi (np. nie otwiera okna HTTP/2), nie trzyma niczego dłużej niż łagodny koniec:
1 s po werdykcie rejestr zwalnia strumień usługi, wpis i miejsce wywołania, a gdy dzwoniący
wróci, dostaje koniec strażnika albo, w środku wiadomości, cięcie.

### Zapadka

W katalogu stanu (`AURA_GUARD_STATE`, musi istnieć) strażnik trzyma plik `ratchet.json` z tym, czego
stan aury już nie może cofnąć, także po restarcie: najwyższą przyjętą wysokość nagłówka aury,
najwyższe przypięcie usługi (licznik z polityką, kluczem i klientem), najwyższą wersję każdej
polityki ze skrótem treści i najwyższe wiązanie każdej usługi (licznik ze skrótem wartości), dla
każdej instalacji. Niższy nagłówek aury nie przechodzi, starsze
przypięcie albo wersja dają `policy_unavailable`, a inne przypięcie o tym samym liczniku albo inna
treść tej samej wersji też. Zapis jest atomowy (plik obok, fsync, zmiana nazwy, fsync katalogu)
i idzie przed publikacją migawki. Błąd zapisu tylko zamyka: stan, który otwiera bramkę, czeka na
zapis, a udowodniony stan bez korzenia albo bramka niegotowa wchodzą od razu. Znaki z nieudanego
zapisu zostają w pamięci (w tym procesie nic starszego już nie przejdzie), a następna migawka
próbuje zapisać je znowu. Sama wysokość
nagłówka idzie na dysk co 64 bloki: niższa zapisana wysokość to dalej poprawna dolna granica.
Pełna zapadka (4 instalacje, 64 przypięcia, 1024 wersje i 64 wiązania na instalację) mieści się
w 1 MiB,
a dłuższej strażnik nie zapisuje. Uszkodzony plik zatrzymuje start strażnika. Katalog stanu ma
jeden strażnik naraz: blokada `state.lock` (`src/state.rs`, jedna dla zapadki i stanu zaufania)
trwa całe jego życie, a drugi strażnik na tym samym katalogu nie startuje.

Zapadka to obrona w głąb: główną ochroną przed starym stanem jest limit wieku nagłówka, a nagłówki
sprawdza lekki klient.

## Życie strażnika

Strażnik (`life::start`, `life::live`) obsługuje wywołania dopiero wtedy, gdy ma klucz stanu
i ma migawkę ze stanu aury na wysokości, którą wymaga pakiet (plan K17 S3, FW-309; wysokość
z pakietu to wysokość stanu, czyli nagłówek − 1):

1. **Czeka na sekrety** (`AwaitingSecrets`). Pakiet otwiera w komórce `serve` swoim kluczem HPKE
   (`open_in_cell`), wyjmuje z niego klucz stanu i punkt kontrolny (`Delivered::for_guard`: dokładnie
   `state-key` o 32 bajtach i `checkpoint`, odmowa podaje same nazwy) i podaje strażnikowi tylko je,
   warunki pakietu, odbiorcę, dla którego go otworzył, i swój klucz HPKE (`life::Delivery`; FW-183: klucze
   HPKE i pakiet są poza strażnikiem). Odbiorcę `serve` składa z adresata, którego oddaje mu
   strażnik (`life::Addressee`: najem `AURA_CELL_LEASE`, usługa, epoka, skrót konfiguracji,
   nadawca), a strażnik i tak porównuje go z własnym: pakiet otwarty dla innego najmu, usługi,
   epoki, konfiguracji albo nadawcy to odmowa `NotForThisGuard` z nazwą pola (FW-306 po stronie
   strażnika, nie na słowo `serve`). Pakiet podpisany więcej niż 120 s po zegarze strażnika to
   odmowa dostawy (FW-309, `CLOCK_LAG`: nadawca podpisuje dokładną chwilę, a zegar komórki może
   trochę odstawać). Strażnik czeka wtedy dalej.
2. **Przyjmuje** jeden klucz na życie procesu: każda następna dostawa dostaje w obsłudze odpowiedź
   „już mam klucz”, a przed nią odmowę `KeyHeld` ze stanem, np. „stan aury 4 poniżej wysokości 5”
   (pomyłka w wysokości nie wisi jako sukces; nowy klucz to nowy proces). Przyjęcie i „już mam
   klucz” niosą dowód trzymania klucza: HMAC-SHA256(klucz stanu, `aura-cell/v1/held` ‖ klucz HPKE
   dostawy), który nadawca sprawdza swoim kluczem stanu (`aura_chain_sdk::secrets::verify_held`);
   komórka, którą ktoś nakarmił innym kluczem, go nie poda. Odmowa `KeyHeld` niesie powód stanu
   (np. ścieżkę pliku albo błąd lekkiego klienta) do `serve`, a dalej do nadawcy, który jest
   zaufany (FW-309); najemca widzi w `/info` sam stan bez powodu. Kopia klucza do dowodów znika
   przy przejściu w odmowę na zawsze. Od przyjęcia zegar strażnika to max(zegar ścienny, czas podpisu pakietu + czas
   monotoniczny od przyjęcia), jeden dla sprawdzeń wywołań, lekkiego klienta i ledgera
   (`clock.rs`): zegar komórki cofnięty po przyjęciu nie cofa strażnika poniżej czasu, który
   potwierdził nadawca. Pakiet jest pod klucz HPKE nowej komórki, więc jego czas jest nie
   wcześniejszy niż jej start, a zatem niż koniec poprzedniego procesu.
3. **Wstaje** (`Starting`): lekki klient biegnie z kluczem, ledger odświeża korzeń, a strażnik
   czeka na pierwszą żywą migawkę ze stanu aury co najmniej na najmniejszej wysokości z pakietu;
   migawka poniżej niej to dalej `Starting` z wysokością w powodzie, jakie by nie było jej
   wiązanie. Każda następna dostawa dla tego strażnika (także odpowiedziana „już mam klucz”)
   podnosi próg do swojej wysokości. Późniejsza dostawa z wysokością ponad stan żywej migawki
   wstrzymuje nowe wywołania (odmowa `chain_unavailable`), dopóki stan aury do niej nie dojdzie;
   strażnik pozostaje w obsłudze, a dziennik ostrzega raz przy takim podniesieniu. Dostawa dla
   innego adresata albo z przyszłości dostaje tę samą odmowę co pierwsza i progu nie rusza. Najem,
   usługę i skrót konfiguracji wiąże pakiet: `serve` otwiera go odbiorcą z danych tego strażnika.
4. **Obsługuje** (`Serving`) za wiązaniem usługi z tym najmem z każdej migawki (FW-316, K18.6),
   do końca życia procesu; każde inne wiązanie to stan **bez wiązania** (`Unbound`, z licznikiem
   wiązania, które strażnik widzi). Bez wiązania strażnik odmawia wywołań `unbound`
   (`failed_precondition`, z licznikiem w nagłówku `aura-binding-sequence`, 0 bez wiązania;
   wywołanie się nie wykonało), widok odpowiada z licznikiem wiązania 0, a dostawa
   dostaje `KeyHeld` bez dowodu trzymania klucza. Proces, klucz stanu, pamięć nonce, token i jego
   plik zostają; wiązanie z tym strażnikiem wraca do obsługi. Migawka bez życia nie zmienia stanu
   (odmawia ledger). Przy pierwszej obsłudze strażnik losuje 32-bajtowy token, zapisuje go
   atomowo (0444) do pliku `KOREA_CALLER_GUARD_TOKEN_FILE`, który czyta usługa
   (`korea::caller::GuardTokenFile`), i dopiero wtedy przyjmuje wywołania. Katalog tego pliku należy do strażnika, nikt inny w nim
   nie pisze i nie leży w katalogu stanu; inaczej strażnik nie startuje (ktoś, kto pisze w tym
   katalogu, zająłby plik tymczasowy tokenu). Jeden token i jeden zapis na życie procesu; plik zostaje
   także po błędzie. Przy każdym wejściu w obsługę z wyższym licznikiem wiązania niż licznik
   bieżącej instancji (także bez stanu bez wiązania między nimi) strażnik losuje 16-bajtową
   instancję (FW-321); ten sam licznik ją zostawia. Nowy proces i nowe wiązanie to nowa
   instancja, którą widok strażnika podaje razem z wersją wpisu katalogu
   (`AURA_GUARD_CATALOG_VERSION`, FW-311). Podpis wywołania obejmuje typ usługi, wersję
   i instancję, więc wywołanie podpisane dla innego uruchomienia dostaje `other_guard` przed
   łańcuchem, także po restarcie z pustą pamięcią nonce. Odmowa podaje w nagłówku
   `aura-catalog-version` wersję, którą ten strażnik obsługuje; `x` jej nie ponawia (wywołanie
   mogło wykonać się tam, dla kogo je podpisano) i tylko mówi to osobie. Czas podpisu jest
   w milisekundach, okno wywołania to 60 s wstecz i 5 s naprzód.
5. **Odmawia na zawsze** (`Refusing`) po błędzie, którego sam nie naprawi: stan zaufania, którego
   nie przyjmie, punkt, który przeczy łańcuchowi, wygasłe zaufanie, plik tokenu, którego nie
   zapisze, dostawa zamknięta przed sekretami. Proces działa dalej i mówi powód; kończy go tylko
   awaria lekkiego klienta albo odświeżania korzenia.

Poza `Serving` wywołanie dostaje `not_serving` z nazwą stanu (w `Unbound`: `unbound`), bez
łańcucha, ciała i usługi. Powód stanu (ścieżki, błędy lekkiego klienta) idzie do dziennika i do
komórki, nie do dzwoniących; w `Unbound` także powód dla komórki jest ogólny, bez danych najmu.
Nawet w `Serving` wywołanie, którego migawka nie ma wiązania z jego instancją, dostaje `unbound`
(wiązanie gdzie indziej) albo `other_guard` (nowsze wiązanie z tym strażnikiem), zanim stan
nadąży za migawką.
`life::start` oddaje też stan (`Started::stage`, dla komórki).

## Widok strażnika

Pod swoim adresem strażnik odpowiada sam na `aura.guard.v1.Guard/View` (`aura-chain-sdk`), w każdym
protokole, bez podpisu, bez przydziałów i bez czytania ciała (pytanie jest puste): chain-id aury i Mirrorboards, wysokość stanu aury, z którego
ma bieżący korzeń, wysokość stanu Mirrorboards, który tym korzeniem czyta, i czas nagłówka tego
korzenia. To jawne wysokości bez treści stanu, z pamięci strażnika: pytanie nie idzie do węzłów.
Od K18.7 (§3) widok podaje też usługę (numer tożsamości z wpisu o nazwie z koperty, przeczytany
z dowodem na tym korzeniu, i jej nazwę), najem (`AURA_CELL_LEASE`) albo miejsce (`AURA_SHARED_PLACE`), licznik wiązania, według
którego strażnik obsługuje, licznik przypięcia gotowej bramki polityki z `policy_ready` (gotowa
bramka; odpięcie z dowodem, bo wpis zostaje z `policy` 0, wtedy licznik odpięcia; albo dowód, że
wpisu nigdy nie było, wtedy licznik 0) i `service_listens`: czy program pod
`AURA_GUARD_UPSTREAM` przyjął połączenie przy ostatniej próbie. Strażnik próbuje sam co sekundę
(`src/listens.rs`), nigdy na żądanie widoku. Próba otwiera połączenie TCP i zamyka je bez
prefacji HTTP/2. Program na serwerze korea (`connectrpc::axum::serve` w connectrpc 0.10) zapisuje
takie zamknięcie tylko na poziomie `trace` („Connection ended with error”), więc przy zwykłym
`KOREA_SERVER_LOG` (np. `info`) sonda nie pisze do dziennika usługi; widać ją dopiero przy `trace`,
raz na sekundę. Widok nie jest uwierzytelniony: dzwoniący decyduje
z niego tylko o czekaniu.
Widok odpowiada w każdym stanie, gdy strażnik ma żywy korzeń; instancję i licznik wiązania podaje
tylko w obsłudze i tylko wtedy, gdy ta sama migawka, która wpuszcza wywołania, wiąże usługę
z tym strażnikiem pod tym licznikiem; inaczej (poza obsługą albo zanim stan dogoni migawkę
z innym wiązaniem) pustą instancję i licznik 0. Bez żywego korzenia odpowiedź to
Unavailable z powodem. Ciało pytania ma najwyżej
64 bajty.
`x` czeka na ten widok po zapisie wpisu, zamiast zgadywać opóźnienie strażnika. Usługa za
strażnikiem nie może mieć typu `aura.guard.v1.Guard`: koperta z takim typem nie wstaje.

## Przebieg wywołania

Od sprawdzeń najtańszych; ciało strażnik czyta dopiero, gdy wszystko poza nim przeszło.

1. Żądanie to POST bez zapytania: metoda i zapytanie leżą poza podpisem (Connect GET niesie
   wiadomość w zapytaniu). Ścieżka to metoda usługi za strażnikiem (`/<typ>/<metoda>`) albo
   jedna z czterech ścieżek cyklu życia zasobu (`/aura.kit.v1.Lifecycle/Create`, `Propose`,
   `Describe`, `Erased`; FW-45), które ma usługa każdego typu z zasobami. Listę i porównanie
   (dokładne, bez wzorca) strażnik bierze z `aura_chain_sdk::resource::lifecycle`; każda inna
   ścieżka to `service_not_here`. Podpis wiąże typ usługi strażnika, więc wywołanie cyklu życia
   podpisane dla innego typu odpada w kroku 3, a polityka usługi ocenia je pełną ścieżką jak
   każdą metodę (`call: all` je obejmuje). Ciało idzie do usługi bez zmian: numer zasobu z ciała
   i jego wpis sprawdza usługa (kit), nie strażnik. Usługa bez zasobów tych metod nie ma, więc
   odpowiada `unimplemented`.
2. Nagłówki `Aura-Delegation` i `Aura-Signature`: po jednym, base64 standardowy z dopełnieniem,
   w postaci kanonicznej (`mirrorboards_chain_sdk::call`).
3. Treść podpisu bez łańcucha i bez kryptografii (`call::screen`, treść
   `mirrorboards/identity/call/v4`): chain-id, cel równy tożsamości usługi strażnika
   (`AURA_GUARD_SERVICE_IDENTITY`), najem komórki (`AURA_CELL_LEASE`; inny to `other_lease`,
   sprawdzany przed instancją, K18.7 §5) albo miejsce wspólnej usługi (inne to `other_place`), typ usługi, wersja katalogu
   i instancja tego uruchomienia strażnika (inna to `other_guard` z nagłówkiem
   `aura-catalog-version`), metoda ze ścieżki, SHA-256 delegacji z nagłówka, czas od 60 s wstecz
   do 5 s naprzód (`time_outside_window` z czasem strażnika w ms w nagłówku `aura-guard-time`).
   Zły podpis w tej postaci nie kosztuje pytania łańcucha.
4. Nonce z treści i numer tożsamości z delegacji w pamięci nonce, bez zapisu: powtórka ważnego
   wywołania odpada bez łańcucha i bez ciała. Potem wiązanie usługi z migawki widoku: bez
   wiązania z instancją wywołania `unbound` albo `other_guard`, także bez pytania łańcucha.
5. Delegacja (FW-103): numer tożsamości z delegacji służy tylko do pytania łańcucha Mirrorboards.
   Wszystkie pytania łańcucha jednego wywołania idą przez jeden widok kopii (jedna wysokość).
   Odpowiedź, której widok nie ma w pamięci, wymaga miejsca na czekanie, a bez niego odmowa jest od
   razu (`calls_exhausted`): 16 miejsc wspólnych przed podpisem, 64 po nim, w tym 16 na tożsamość
   (`src/waiting.rs`). Odczyty sprzed podpisu zostają w pamięci dopiero, gdy podpis przejdzie.
   Strażnik sprawdza podpis i treść delegacji kluczem tożsamości z łańcucha, zaraz potem podpis
   wywołania kluczem z delegacji, dopiero wtedy pyta o odwołanie; po nim, na świeżym zegarze,
   jeszcze okres delegacji i okno wywołania. Każde pytanie łańcucha ma limit czasu
   (`AURA_GUARD_CHAIN_TIMEOUT`). Na końcu reguły rodzaju delegacji (FW-329), więc obcy bez ważnego
   podpisu nie kosztuje pytań o najem:
   - `CLIENT` (urządzenie): tożsamość nie ma wpisu usługi (`client_of_a_service`);
   - `SERVICE` (działająca usługa): delegacja jest dla tej aury (`caller_installation`), tożsamość ma
     tu publiczny wpis usługi (`caller_not_a_service`), jej wiązanie wskazuje najem albo miejsce
     z delegacji (`caller_unbound` z licznikiem wiązania w nagłówku `aura-caller-binding-sequence`),
     a najem trwa i ma środki (`caller_lease`). Łańcuch sam nie zauważa, że środki się skończyły,
     więc strażnik liczy to z konta depozytu. Miejsce dzwoniącego pamięta do końca migawki, dla
     najwyżej 1024 usług.
6. Usługa strażnika na łańcuchu: publiczny wpis usługi tej instalacji i tego typu. Odpowiedź
   węzła o innej tożsamości, niż o którą strażnik pytał (inny numer z delegacji, inna nazwa
   usługi), to `chain_unavailable`: łańcuchowi nie można wtedy wierzyć. Potem bramka polityki
   z tej samej migawki (sekcja wyżej); bramka innej usługi niż przeczytana to też
   `chain_unavailable`.
7. Miejsce wywołania w locie: przydział tożsamości (`AURA_GUARD_CALLS_PER_IDENTITY`) i limit
   strażnika (`AURA_GUARD_MAX_CALLS`). Bez miejsca odmowa od razu (`calls_exhausted`), zamiast
   kolejki do usługi. Miejsce trzyma czytanie ciała, przekazanie i cała odpowiedź, także
   strumień `watch --follow`; wraca, gdy odpowiedź się skończy albo klient ją porzuci. Limit
   strażnika nie może być większy niż limit strumieni usługi na połączeniu strażnika
   (`KOREA_SERVER_MAX_STREAMS` usługi): strażnik ma do niej jedno połączenie HTTP/2.
8. Ciało: przed czytaniem strażnik rezerwuje jego bajty, tyle, ile zapowiada `Content-Length`,
   a bez niego po 64 KiB w miarę, jak przychodzi, najwyżej `MAX_BODY_BYTES`, czyli jedną wiadomość
   w kopercie (1 MiB + 5 B; większy `Content-Length` to od razu `body_too_large`). Rezerwacja
   mieści się w przydziale tożsamości i w limicie strażnika, które wynikają z jego pamięci
   ([Pamięć](#pamięć)); bez miejsca
   `bodies_exhausted`, więc jedna tożsamość z wolnymi ciałami nie blokuje innych. Bajty wracają,
   gdy usługa weźmie ciało, a nie dopiero z jej odpowiedzią. Ciało ma najwyżej zarezerwowane
   bajty i dochodzi do bufora w terminie, który rośnie z tym, co przyszło: trzecia część
   `AURA_GUARD_BODY_TIMEOUT` od razu, a reszta w miarę, jak przychodzą bajty, cała przy największym
   ciele. Przy domyślnych `30s` cisza od początku trwa najwyżej 10 s, a ciało z `Content-Length`,
   które płynie co najmniej 36 KB/s, zdąży; ciału bez niego może w trakcie zabraknąć przydziału, a strażnik,
   który się zamyka, czeka na ciała najwyżej 10 s;
   strumienie od klienta i dwukierunkowe nie przechodzą. Ciało to całe wiadomości po najwyżej
   1 MiB (FW-294): każda koperta, a bez kopert (Connect bez strumienia) całe ciało. Ciało, które
   kończy się w kopercie, to `body_unreadable`. Jego SHA-256 musi się zgadzać z podpisem, a okno
   podpisu i okres delegacji nie mogą się skończyć, zanim ciało dojdzie. Gdy w trakcie ciała przyszedł
   nowszy korzeń z aury, strażnik po skrócie ciała sprawdza na nim jeszcze raz klucz dzwoniącego:
   odwołanie, klucz tożsamości i miejsce dzwoniącej usługi (krok 5); zmianę bramki ocenia rejestr. Na te
   sprawdzenia jest razem jeden `AURA_GUARD_CHAIN_TIMEOUT`, a gdy łańcuch nie odpowie, odmową jest
   `chain_unavailable`. Bez nowego korzenia nie ma ani jednego pytania więcej.
9. Pamięć nonce (`src/nonces.rs`): jeden podpis przechodzi najwyżej raz. Wpis to numer tożsamości, czas podpisu
   i nonce. Miejsc jest stała liczba ([Pamięć](#pamięć)); gdy ich brakuje, strażnik zapomina najstarszy podpis
   tej tożsamości, która ma ich najwięcej, więc kto dzwoni dużo, skraca okno sobie. Zapomniany
   podpis, z braku miejsca albo po końcu okna, zostawia próg czasu: podpis nie późniejszy niż próg
   to `call_overtaken` z czasem strażnika w nagłówku `aura-guard-time`. Taka odmowa nie mówi, czy to
   wywołanie już się wykonało. Próg sprawdza też krok 5, zaraz po podpisie, a rozstrzyga zapis,
   który odczytuje zegar z pamięcią na wyłączność. Zapis przychodzi po wpisie do rejestru odpowiedzi, więc
   wywołanie, którego nie wpuści polityka zmieniona w czasie jego ciała, nie zużywa nonce. Restart
   zapomina wszystko; powtórkę zatrzymuje wtedy instancja strażnika w podpisie. Tożsamość, której wywołania
   w czasie jednego jej ciała zapełnią pamięć nonce, dostaje po tym ciele `call_overtaken`; innych to nie
   dotyczy. Gdy zegar strażnika ucieknie w przód i wróci, próg z tego czasu zostaje: tożsamości bez wpisów
   dostają `call_overtaken`, dopóki zegar go nie minie. Restart strażnika zdejmuje próg bezpiecznie.
10. Przekazanie przez h2c, z odpowiedzią usługi (nagłówkami) w limicie czasu. Strumień (Connect
    z typem treści `application/connect+…`, każde wywołanie gRPC i gRPC-Web) ma
    `AURA_GUARD_STREAM_TIMEOUT`: usługa otwiera strumień od razu, a potem trwa on dowolnie.
    Wywołanie Connect bez strumienia ma `AURA_GUARD_UNARY_TIMEOUT`: nagłówki jego odpowiedzi
    przychodzą z całą odpowiedzią, więc to limit całej akcji. W gRPC i gRPC-Web nagłówki nie
    mówią, czy metoda jest strumieniem, a strażnik nie zna metody, więc metoda unarna gRPC też
    musi dać nagłówki w limicie otwarcia.
    Strażnik usuwa nagłówki połączenia (także nazwane w `Connection`), `Forwarded`, każdy
    `X-Forwarded-*` i każdy `Aura-*` od dzwoniącego; nazwę z `_` traktuje jak z `-`. Dopisuje
    `Aura-Caller-Identity`, `Aura-Caller-Number`, `Aura-Caller-Namespace`, `Aura-Caller-Delegation`,
    `Aura-Catalog-Version` (wersja katalogu, w której sprawdził wywołanie, czyli jego własna)
    i `Aura-Guard-Token`, token, który zna tylko on i usługa (`korea::caller`): bez niego usługa
    nie wierzy nagłówkom dzwoniącego, więc ominięcie strażnika nic nie daje. `Accept-Encoding`,
    `Connect-Accept-Encoding` i `Grpc-Accept-Encoding` strażnik nadpisuje na `identity`. Samo
    usunięcie nie wystarcza: connectrpc wziąłby wtedy kodowanie żądania, a przeglądarka dopisuje
    swoje `Accept-Encoding` sama. Ciało idzie bez zmian.
11. Odpowiedź (FW-294, FW-295), opisana niżej w „Kontrakcie odpowiedzi usługi”.

## Kompresja i rozmiar wiadomości (FW-294)

Wywołania przez strażnika idą bez kompresji w obie strony, a każda wiadomość ma najwyżej
`MAX_MESSAGE_BYTES` (1 MiB, stała w `mirrorboards-chain-sdk::call`, tę samą bierze `x`). Bez
kompresji długość na drucie to długość wiadomości, więc strażnik pilnuje reguły bez
rozpakowywania. Większe dane idą przez XS3 (AF-Q143).

Żądanie:
- odmowa `request_not_supported`, gdy któryś z nagłówków `Content-Encoding`,
  `Connect-Content-Encoding` albo `Grpc-Encoding` nie jest `identity`, gdy koperta ma bit
  kompresji (0x01) i dla `application/grpc-web-text` (strażnik nie dekoduje base64);
- na czterech ścieżkach cyklu życia zasobu odmowa `request_not_supported` dla każdego typu treści
  poza dokładnie jednym nagłówkiem `Content-Type: application/proto` (bez parametrów, bez innej
  wielkości liter) i dla każdego nagłówka `Content-Encoding`, także `identity`: bez JSON,
  strumienia Connect i gRPC. Skarbiec podpisuje te wywołania po
  numerze zasobu z ciała czytanym jako sama wiadomość protobuf, więc usługa nie może dostać tego
  ciała w kodowaniu, które czyta inaczej. Odmowa idzie przed łańcuchem i ciałem.

## Kontrakt odpowiedzi usługi

- Strażnik usuwa z nagłówków i trailerów HTTP odpowiedzi każdy `Aura-*`, także trailer unarnej
  odpowiedzi Connect (`Trailer-Aura-*`), z `_` jak z `-` (FW-295). Treści strumienia nie
  przepisuje: koperty trailerów gRPC-Web i JSON końca strumienia Connect są tekstem usługi.
  Dzwoniący nie traktuje `Aura-*` z odpowiedzi jako słów strażnika.
- Nagłówek kodowania treści inny niż `identity` to `answer_not_supported`, zanim strażnik odda
  nagłówki.
- Strumień (strumień Connect, gRPC, gRPC-Web): strażnik zna długość każdej koperty z jej
  nagłówka. Koperta ponad 1 MiB (`answer_too_large`), z bitem kompresji (także koniec
  strumienia Connect z flagą 0x03 i trailery gRPC-Web 0x81) albo z bitem flagi, którego rodzina
  nie zna (`answer_not_supported`; dzwoniący connectrpc nieznane bity pomija, więc taka koperta
  ominęłaby limit):
  - przechodzą bajty przed jej nagłówkiem, ani bajt z niej;
  - odpowiedź kończy się własnym końcem rodziny z odmową, jak przy werdykcie;
  - usługa od razu traci strumień.
  Bajty po końcu strumienia w ciele (Connect, gRPC-Web) nie przechodzą: koniec usługi już
  przeszedł, więc strażnik kończy ciało bez nich, a usługa od razu traci strumień.
  Takie zdarzenia działają tylko przed werdyktem. Po werdykcie przechodzi już tylko reszta
  bieżącej, przyjętej wiadomości.
- Unarna odpowiedź Connect ma dokładny `Content-Length`, inaczej strażnik odmawia
  (`answer_not_supported`): bez długości nie zna rozmiaru wiadomości, zanim ją przekaże.
  `Content-Length` ponad 1 MiB to `answer_too_large`. Ciało dłuższe niż jego `Content-Length`
  strażnik tnie (`Limited`, poza tym pilnuje tego HTTP/2). Serwer Korei (`korea::server::run`)
  dopisuje długość sam, a usługa spoza Korei musi ją wysyłać. To samo dotyczy każdej odpowiedzi
  bez kopert: statusu innego niż 200 i innej rodziny niż wywołanie.

Świadome decyzje:
- Strażnik nie odróżnia dzwoniącemu swojej odmowy od błędu usługi. Usługa może wysłać ten sam
  tekst `<powód>: <szczegół>` w końcu strumienia albo w trailerach, a pełnego uwierzytelnienia
  końca Connect strażnik nie da bez parsowania JSON. `x` mówi więc „refused by the guard or the
  service”.
- Strumień nie ma łącznego limitu bajtów. Bajty idą przez strażnika z backpressure: strażnik
  trzyma najwyżej 4 bajty nagłówka koperty, a z odpowiedzi, której dzwoniący nie odbiera,
  najwyżej jedno okno strumienia HTTP/2 do usługi (`SERVICE_STREAM_WINDOW`, 32 KiB) i jedną ramkę,
  bo następną bierze dopiero, gdy poprzednia wyszła do gniazda (`src/paced.rs`). Okno
  połączenia z usługą to `max_calls` takich okien (domyślnie 4 MiB), więc odpowiedzi, których
  nikt nie czyta, nie zatrzymują odpowiedzi innych wywołań. Gwarancja wynika z tej arytmetyki
  okien (test `the_connection_window_holds_the_stream_windows_of_all_calls`) i z tego, że
  strażnik naprawdę ogłasza te okna usłudze: test `the_guard_opens_the_service_connection_with_its_windows`
  czyta surowe ramki SETTINGS i WINDOW_UPDATE połączenia. Test zachowania z dwoma dzwoniącymi
  wypadł: na loopbacku nie odróżniał tych okien od domyślnych okien hyper (bajty nieczytanych
  strumieni stają wcześniej, w buforach wysyłki i gniazd). Długi strumień zajmuje
  miejsce wywołania (przydział tożsamości) do końca albo do przerwania przez dzwoniącego.
- `DRAIN_BYTES` zostaje 64 KiB. Werdykt w trakcie wiadomości 64 KiB–1 MiB to twarde cięcie.
  Większy drenaż to więcej danych po zakazie.
- Budżet elementów buffa zostaje domyślny (32 MiB), czyli około 32× wzmocnienia na wiadomość
  1 MiB przy dekodowaniu. Dla dzwoniącego CLI to akceptowalne.
- Nagłówki i trailery HTTP ogranicza HTTP/2 (`max_header_list_size` klienta, 16 KiB). Koperty
  trailerów gRPC-Web i końca strumienia Connect obejmuje limit wiadomości.
- Cechy kompresji connectrpc wracają do grafu przez unifikację cech (`connectrpc-health` bierze
  domyślne), więc o braku kompresji nie decyduje lista cech: widok strażnika, jego klienci
  węzłów, serwer Korei i klienci `x` ustawiają jawnie pusty `CompressionRegistry`.

## Odmowy

Każda odmowa ma powód i kod z tabeli SDK (`aura_chain_sdk::guard::Reason`, wektor
`testdata/guard/refusals.json`), którą zna też `x`; strażnik trzyma tylko przekład kodu na
`connectrpc` i sprawdza go z tabelą dla każdego powodu. Komunikat to `<powód>: <szczegół>`. Szczegół nazywa nagłówek
albo regułę, nigdy wartość z żądania. Odpowiedź jest w protokole żądania: gRPC i gRPC-Web
bez ciała, ze statusem w nagłówkach; strumień Connect z ramką końca; wywołanie Connect
ze statusem HTTP kodu i JSON. Typ treści odmowy pochodzi ze stałego zbioru, nigdy wprost
z żądania.

| Powód | Kod |
|---|---|
| `header_missing`, `header_repeated`, `header_invalid` | `unauthenticated` |
| `delegation_invalid`, `delegation_not_yet_valid`, `delegation_expired`, `delegation_revoked` | `unauthenticated` |
| `identity_unknown`, `signature_invalid`, `time_outside_window`, `nonce_used` | `unauthenticated` |
| `target_unknown`, `target_not_here`, `policy_denied` | `permission_denied` |
| `client_of_a_service`, `caller_installation`, `caller_not_a_service` | `permission_denied` |
| `caller_unbound`, `caller_lease` | `failed_precondition` |
| `policy_unavailable`, `other_guard`, `other_lease`, `other_place`, `no_catalog_entry`, `unbound` | `failed_precondition` |
| `moved` | `aborted` |
| `service_not_here`, `request_not_supported` | `unimplemented` |
| `body_too_large`, `call_overtaken`, `calls_exhausted`, `bodies_exhausted`, `answer_too_large` | `resource_exhausted` |
| `answer_not_supported` | `internal` |
| `body_unreadable` | `invalid_argument` |
| `body_too_slow` | `deadline_exceeded` |
| `chain_unavailable`, `service_unavailable`, `not_serving` | `unavailable` |

## Uruchomienie

Konfiguracja (`config.rs`): z koperty `korea_server` tylko adres nasłuchu `KOREA_SERVER_LISTEN`
(w komórce ustawia go aura-cell), a reszta ustawień serwera strażnika (dziennik `info`, zamykanie,
keepalive) to wartości domyślne korea w mierzonym obrazie: najemca nie
steruje serwerem strażnika, a `KOREA_SERVER_*` w env usługi należą do usługi (K17 S6). Do tego
koperta `korea_caller` (`KOREA_CALLER_GUARD_TOKEN_FILE`, plik, do którego strażnik zapisuje token,
a usługa go czyta) i koperta `aura_guard`. Zmienna z przedrostkiem `AURA_GUARD_`, `KOREA_SERVER_`
albo `KOREA_CALLER_`, której strażnik nie przyjmuje, to odmowa startu: skrót podanych zmiennych
wiąże konfigurację strażnika z najmem (`aura_chain_sdk::cell::guard_config`, FW-306, FW-316).
Odmową jest też każda inna zmienna `AURA_*` i `KOREA_*`, której skrót nie obejmuje i której nie ma
z powodem na liście SDK (`GuardOf::outside`).
Zmienne, wymagane, adresy (`IP:port` w postaci kanonicznej) i trzy punkty łańcuchów, które wpisuje
provider, przypina plik `aura-chain-sdk/testdata/cell/guard-environment.json`; test
`every_variable_of_the_guard_is_in_the_file_of_the_sdk` porównuje go z kopertami strażnika.
Każda wartość koperty `aura_guard` ma jeden zapis (`cell::guard_envelope::check_values` z SDK,
te same reguły co u providera, operatora i w `x`): strażnik sprawdza wartości surowe przy starcie,
zanim odczyt koperty je przytnie, a wartość w innym zapisie (przycięta, ze znakiem, z zerem
wiodącym, wielkimi literami, spoza UTF-8) to odmowa startu z nazwą zmiennej, nigdy cicha
poprawka: jedna wartość ma jeden skrót konfiguracji. Test
`the_guard_takes_exactly_the_values_of_the_shared_vector` przechodzi przez wspólny wektor
`aura-chain-sdk/testdata/cell/guard-values.json`.

| Zmienna | Znaczenie |
|---|---|
| `AURA_GUARD_AURA` | adres gRPC węzła aury instalacji z bieżącym korzeniem Mirrorboards z dowodem, np. `127.0.0.1:9190` |
| `AURA_GUARD_AURA_RPC` | adres CometBFT RPC tego samego węzła aury, np. `127.0.0.1:26757`: bloki i zbiory walidatorów dla lekkiego klienta; podany wprost |
| `AURA_GUARD_CHECKPOINT_HEIGHT` | wysokość punktu kontrolnego instalacji, od 3 do `i64::MAX` |
| `AURA_GUARD_CHECKPOINT_HASH` | skrót nagłówka punktu kontrolnego, 64 małe cyfry szesnastkowe |
| `AURA_GUARD_OPERATOR` | klucz Ed25519 operatora instalacji, 64 małe cyfry szesnastkowe, którym sprawdza się podpis punktu z dostawy (FW-332); można pominąć: poza localnetem strażnik nie wejdzie wtedy od punktu z dostawy |
| `AURA_GUARD_CHAIN` | adres gRPC węzła łańcucha Mirrorboards z wpisami z dowodem, np. `127.0.0.1:9090`; strażnik mu nie ufa |
| `AURA_GUARD_CHAIN_ID` | chain-id łańcucha Mirrorboards |
| `AURA_GUARD_INSTALLATION` | instalacja Aury: chain-id jej aura chaina, np. `aura-localnet` |
| `AURA_GUARD_UPSTREAM` | adres programu za strażnikiem (h2c), np. `127.0.0.1:8091` |
| `AURA_GUARD_WORKLOAD_DIGEST` | skrót programu i jego ustawień z manifestu (`aura_chain_sdk::manifest::Service::workload_digest`), 64 małe cyfry szesnastkowe; strażnik go nie sprawdza, tylko trzyma w konfiguracji, więc leży w skrócie konfiguracji i każda zmiana programu niesie nowe wiązanie (K18.7 §2) |
| `AURA_GUARD_SERVICE_TYPE` | typ usługi, np. `xboards.echo.v1.Echo` |
| `AURA_GUARD_CATALOG_VERSION` | wersja wpisu typu w katalogu aury, którą strażnik obsługuje (FW-311), od 1, bez wartości domyślnej; bez wpisu tej wersji w katalogu z dowodem wywołania dostają `no_catalog_entry` |
| `AURA_GUARD_SERVICE_IDENTITY` | pełna nazwa tożsamości usługi, np. `mania/echo`: jedyny cel, który strażnik przyjmuje |
| `AURA_GUARD_STATE` | trwały katalog stanu strażnika, który musi istnieć: zapadka `ratchet.json` i stan zaufania `trust.state`; bez niego strażnik nie wstaje |
| `AURA_GUARD_SENDER` | klucz podpisu jedynego nadawcy sekretów (Ed25519, 64 małe cyfry szesnastkowe, punkt w jedynym zapisie spoza małego podgrupowania); w skrócie konfiguracji, więc podmieniony klucz nie otworzy pakietu uczciwego nadawcy |
| `AURA_GUARD_EPOCH` | epoka klucza pakietów sekretów (FW-208), którą komórka przyjmuje; jak nadawca, wymagana w komórce, a odmawiana we wspólnej usłudze |
| `AURA_GUARD_CHAIN_TIMEOUT` | limit czasu jednego pytania łańcucha; domyślnie `5s` |
| `AURA_GUARD_ROOT_REFRESH` | odstęp pobrań korzenia z aury w tle i odświeżeń lekkiego klienta; domyślnie `3s` |
| `AURA_GUARD_LIGHT_TIMEOUT` | termin jednej aktualizacji lekkiego klienta z bisekcją; domyślnie `30s` |
| `AURA_GUARD_BODY_TIMEOUT` | limit czasu największego ciała żądania; cisza od początku trwa najwyżej trzecią część, a mniejsze ciało ma odpowiednio mniej (krok 8), więc `10s` daje ciszy 3,3 s; wartość bliska 60 s, czyli okna podpisu, nic nie daje; domyślnie `30s` |
| `AURA_GUARD_STREAM_TIMEOUT` | limit czasu na otwarcie strumienia: Connect, gRPC i gRPC-Web (nagłówki odpowiedzi usługi); domyślnie `10s` |
| `AURA_GUARD_UNARY_TIMEOUT` | limit czasu na odpowiedź usługi na wywołanie Connect bez strumienia, czyli całą akcję; domyślnie `5m` |
| `AURA_GUARD_MAX_CALLS` | limit wywołań w locie strażnika, od 1 do `MOST_CALLS` z SDK (8191), nie większy niż pozwala pamięć strażnika ([Pamięć](#pamięć)) ani niż `KOREA_SERVER_MAX_STREAMS` usługi; domyślnie `DEFAULT_MAX_CALLS` z SDK (128) |
| `AURA_GUARD_CALLS_PER_IDENTITY` | przydział wywołań w locie jednej tożsamości, nie większy niż `AURA_GUARD_MAX_CALLS`; domyślnie `DEFAULT_CALLS_PER_IDENTITY` z SDK (32) |

Każdy czas koperty (`*_TIMEOUT`, `AURA_GUARD_ROOT_REFRESH`) ma najwyżej dobę i jest zapisany
w największej jednostce, która go dzieli (`1m`, nie `60s`; reguła SDK). Termin, który i tak
wyszedłby poza zegar monotoniczny, to błąd aktualizacji lekkiego klienta, nie panika.

Najem komórki strażnik czyta z `AURA_CELL_LEASE` (`owner/dseq/gseq/oseq/provider`), a usługę
manifestu z `AURA_CELL_MANIFEST_SERVICE` (wymagana, bez wartości domyślnej), tych samych zmiennych
co komórka; skrót konfiguracji ich nie obejmuje (najem wiąże raport i pakiet, a obie wartości
wiązanie usługi na łańcuchu). Limit pamięci swojego kontenera czyta z `AURA_CELL_GUARD_MEMORY`
([Pamięć](#pamięć)). Skrót
konfiguracji (`Config::config_hash`) liczy strażnik z podanych zmiennych swoich kopert, z wartościami
bez przycinania, tak jak nadawca z koperty w SDL. Wartość spoza UTF-8 zatrzymuje strażnika tylko
w zmiennej z jego przedrostkiem. Nieznana zmienna `AURA_*` albo `KOREA_*` to odmowa startu,
a pozostałych zmiennych procesu strażnik nie czyta.

Port strażnika przyjmuje tylko HTTP/2 (h2c): połączenie HTTP/1.1 kończy się od razu, z wpisem
w dzienniku. Sondy zdrowia na nim nie ma; gotowość komórki podaje `aura-cell` na swoim porcie sondy.

Strażnika usługi na najmie uruchamia `aura-cell` w komórce (S4), także na localnecie.

### Pamięć

Strażnik wie, ile pamięci ma jego kontener, i z tego liczy, ile trzyma naraz (`src/memory.rs`):
połączenia, bajty ciał i nonce. Gdy miejsca na połączenie albo ciało nie ma, odmawia, zanim
pamięci zabraknie. Limit podaje w bajtach ten, kto uruchamia kontener: `AURA_CELL_GUARD_MEMORY`
w komórce, `AURA_SHARED_MEMORY` we wspólnej usłudze. Brak wartości, mniej niż 64 MiB w komórce
i 72 MiB we wspólnej usłudze (odmowa nazywa tę wartość) albo więcej wywołań w locie, niż ta
pamięć uniesie, to odmowa startu. Skrót konfiguracji limitu nie obejmuje: żadne sprawdzenie od
niego nie zależy. Tabela niżej to strażnik komórki. Strażnik wspólnej usługi liczy ponad to
4 MiB na odczyty `Relay` w locie: osiem zwykłych (każdy do dwóch stron wiązań; SDK liczy rekordy
odpowiedzi przed dekodowaniem) i jeden katalogu (do trzech odpowiedzi po 528 KiB). Potrzebuje więc
co najmniej 72 MiB i ma o trzy połączenia mniej niż w tabeli. Odpowiedzi `Relay` i `Ledger` od końca
odczytu, jeszcze przed zakodowaniem, aż program obok je odbierze, w tym rachunku nie ma. Jest ich
najwyżej 400 (4 połączenia po 100 pytań naraz): 206 MiB, gdy każda niesie największy wpis katalogu,
a w JSON-ie 275 MiB. Zapas strażnika z 72 MiB mieści 20 takich odpowiedzi (15 w JSON-ie), a ze
128 MiB 37 (27), więc program musi je odbierać.

| Pamięć | Ciała 1 MiB naraz | Ciała 1 MiB naraz jednej tożsamości | Połączenia | Zapamiętane wywołania |
|---|---|---|---|---|
| 64 MiB | 6 | 2 | 16 | 6144 |
| 128 MiB | 18 | 4 | 49 | 18 816 |
| 256 MiB | 43 | 10 | 115 | 44 160 |

Połączenia do strażnika otwiera brama, z każdego swojego wątku osobno, więc bywa ich więcej niż miejsc.
Nowe dostaje miejsce najdłużej bezczynnego, a gdy wszystkie mają wywołania w toku, czeka do 7 sekund, aż
któreś je skończy. Na jednym połączeniu mieści się 16 wywołań (`CALLS_PER_CONNECTION` w SDK); brama musi znać tę liczbę
z góry, bo wywołania ponad nią na świeżym połączeniu przepadają, zanim strażnik ją ogłosi.

Nagłówki żądania mają najwyżej 4 KiB (nazwy, wartości i 32 bajty na pole); większe dostają 431.
Brama przed strażnikiem musi odmawiać nagłówków, które mają więcej niż 8 KiB nazw i wartości albo 100 pól
(`GATEWAY_HEADERS`, `GATEWAY_FIELDS`).

### Wspólna usługa

Usługę, którą provider prowadzi dla wielu organizacji poza najmem (AF-Q313), prowadzi ten sam strażnik
w binarce `aura-guard-shared`. Różni się tylko tym, skąd bierze swoje dane:

- Miejsce i adres są w kopercie `aura_shared` i muszą być te same co w wiązaniu usługi. Skrót
  konfiguracji ich nie obejmuje.
- Klucz stanu jest w pliku, który daje provider. Strażnik nie bierze pakietów, więc
  `AURA_GUARD_SENDER` i `AURA_GUARD_EPOCH` to odmowa startu. Punktu kontrolnego z dostawy
  też nie dostaje, ma tylko ten z koperty, więc odmową jest także `AURA_GUARD_OPERATOR`. Dlatego działa tylko na `aura-localnet`:
  gdzie indziej klucz da usługa kluczy.
- Serwer usługi pyta strażnika o aurę na gnieździe uniksowym (`aura.guard.v1.Ledger`): `Resources`
  daje do 100 wpisów zasobów z jednego stanu z ich życiem, a `Locate` miejsce innej wspólnej usługi.
  Gniazdo ma prawa `0600` i leży w katalogu `0700`, do którego wchodzi tylko użytkownik strażnika, więc
  serwer działa jako ten sam użytkownik. Bez żywego stanu odpowiedź to `unavailable`, nigdy stary stan.
- Program usługi, który sam sprawdza dowody, ma na tym samym gnieździe `aura.guard.v1.Relay`:
  nagłówek aury, któremu ufa lekki klient strażnika, z chain-id obu łańcuchów (chain-id Mirrorboards
  i punkt instalacji z koperty), wpisy aury i Mirrorboards z zamkniętej listy z dowodem od węzła,
  którego strażnik nie sprawdza, i strony numerów usług z wiązaniem. Odczyty `Relay` mają osiem
  własnych miejsc i dziewiąte tylko na katalog, więc nie zabierają ich pytaniom `Ledger` ani
  wywołaniom z sieci. `Relay` ma tylko strażnik wspólnej usługi: gniazdo łącznika komórki
  (`local::serve`) go nie zna.
- Gniazdo przyjmuje najwyżej 4 połączenia naraz, wspólnie dla `Ledger` i `Relay`, a na każdym
  najwyżej 100 pytań naraz. Programowi wystarcza jedno połączenie, wspólne dla jego klientów:
  także bezczynne zajmuje miejsce, dopóki program go nie zamknie, a piąte strażnik przyjmie dopiero,
  gdy któreś się zwolni, więc pytanie na nim czeka do terminu klienta. Program, który zajmie
  wszystkie, np. długimi odczytami `Relay`, dostaje dalej odpowiedzi `Ledger` na swoich połączeniach,
  a nowe połączenie czeka. Do gniazda wchodzi tylko ten sam użytkownik, więc to
  ten sam program: szkodzi sobie. Wywołania z sieci mają port strażnika i własne połączenia,
  a z 32 miejsc odczytów łańcuchów pytania `Ledger` biorą najwyżej 8: `Resources` 4 i `Locate` 4,
  a osobno liczą się też pytania w toku, po 32, więc milczący węzeł Mirrorboards nie wstrzymuje
  odczytu zasobów. Pytania o ten sam zasób na
  jednym nagłówku aury czekają na jeden odczyt, a strażnik pamięta wynik do następnego nagłówka;
  tak jest z pierwszymi 1024 zasobami, o które program zapyta na tym nagłówku, a każde pytanie
  o następny to osobny odczyt.
- Ten sam użytkownik oznacza, że serwer usługi może czytać klucz stanu strażnika i pisać w jego
  katalogu stanu: strażnik nie jest od niego oddzielony. Na `aura-localnet` to wystarcza; gdzie
  indziej strażnik i serwer muszą działać jako osobni użytkownicy.

| Zmienna | Znaczenie |
|---|---|
| `AURA_SHARED_PLACE` | miejsce usługi, `provider/nazwa` |
| `AURA_SHARED_ADDRESS` | adres `host:port`, pod którym łączą się dzwoniący |
| `AURA_SHARED_SEALING_KEY` | klucz pieczętowania z wiązania usługi kluczy, 64 małe cyfry szesnastkowe; inna usługa go nie podaje |
| `AURA_SHARED_STATE_KEY_FILE` | plik klucza stanu: 32 bajty, zwykły plik użytkownika strażnika, bez praw dla innych |
| `AURA_SHARED_MEMORY` | limit pamięci kontenera strażnika w bajtach ([Pamięć](#pamięć)) |
| `AURA_SHARED_LEDGER_SOCKET` | ścieżka gniazda odczytu aury, w katalogu 0700 użytkownika strażnika |

## Układ

- `src/life.rs`: życie strażnika: dostawa sekretów, start, token i stany (`Stage` w `src/stage.rs`).
- `src/at.rs`: gdzie działa strażnik: najem albo miejsce.
- `src/shared.rs`, `src/bin/aura-guard-shared.rs`: proces strażnika wspólnej usługi.
- `src/local.rs`: gniazdo odczytu aury (`Resources`, `Locate`) na migawkach z `src/ledger.rs`.
- `src/local/relay.rs`: odczyty z dowodem do sprawdzenia przez program wspólnej usługi (`Relay`)
  i gniazdo strażnika wspólnej usługi z `Ledger` i `Relay`.
- `src/clock.rs`: zegar strażnika z dolną granicą od przyjęcia sekretów.
- `src/config.rs`: koperty strażnika, punkt kontrolny, limity i odmowa nieznanych zmiennych.
- `src/memory.rs`: granice strażnika z limitu pamięci jego kontenera.
- `src/waiting.rs`: miejsca na czekanie na łańcuch.
- `src/reads.rs`: odczyty łańcucha w pamięci, wspólne odczyty w toku i ostatni dzwoniący, których
  strażnik czyta na nowym korzeniu, zanim zadzwonią.
- `src/paced.rs`: odpowiedź ramka po ramce.
- `src/quota.rs`: przydziały w locie (wywołania i bajty ciał) na tożsamość i dla strażnika.
- `src/check.rs`: sprawdzenie wywołania.
- `src/caller.rs`: klucz dzwoniącego i reguły rodzaju delegacji, te same przy wejściu wywołania i przy
  ocenie odpowiedzi w toku.
- `src/guard.rs`: serwis `tower_service::Service` dla `korea::server::run_http`, przekazanie
  i widok strażnika (`aura.guard.v1.Guard`).
- `src/ledger.rs`: stan łańcucha Mirrorboards z kopii w aurze (cechy `Ledger` i `View`,
  `ProvenLedger` nad węzłem aury `AuraNode` i węzłem Mirrorboards `MirrorboardsNode`).
- `src/trust.rs`: lekki klient aury (`Follower`) i stan zaufania `trust.state`.
- `src/state.rs`: katalog stanu z blokadą i zapisem atomowym oraz klucz stanu (`StateKey`).
- `src/ratchet.rs`: zapadka.
- `src/nonces.rs`: pamięć nonce.
- `src/refusal.rs`: kody `connectrpc` powodów z tabeli SDK (`aura_chain_sdk::guard`, wektor `testdata/guard/refusals.json`) i odpowiedź w protokole żądania.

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
limit ciał w locie i kształt odmowy na drucie. Ten sam podpis nie przechodzi drugi raz na końcu
okna, po skoku zegara ani po zapomnieniu z braku miejsca. Testy
`tests/life.rs` prowadzą życie strażnika przez `life::live` z atrapą lekkiego klienta: odmowy
dostawy (FW-309, nie sam klucz stanu), start do wysokości z pakietu, token w pliku dopiero
w obsłudze, odmowę wywołania podpisanego dla wcześniejszego uruchomienia, odmowę na zawsze bez
końca procesu i koniec po awarii.

Testy `tests/trust.rs` sprawdzają lekki klient na łańcuchu z tendermint-testgen podpisanym
kluczami ed25519, z AppHash z wektorów parametrów staking (`aura-chain-sdk`,
`testdata/light/staking.json`), na atrapie CometBFT RPC i ze wstrzymanym czasem tokio: wejście
od punktu i śledzenie aury, restart od punktu do zapisanej wysokości (także w kilku
aktualizacjach), zapisany nagłówek spoza łańcucha punktu (podpisany przez obcy zbiór) i powyżej
węzła, zapis nie wyżej od punktu, punkt, który nie jest nagłówkiem swojej wysokości, punkt poza
okresem z dowodu i poza oknem wejścia (także przy świeżym zapisie), wygaśnięcie okresu z dowodu,
wejście od podpisanego punktu z dostawy po wygaśnięciu własnego zaufania i odmowę bez podpisu,
nagłówek bez dowodu okresu (brak, dowód innego korzenia, brak odpowiedzi), uszkodzony plik (pole,
skrót, wysokość, JSON, rozmiar), stan innej instalacji, zegar cofnięty poniżej punktu, zapis przy
zmianie zbioru, rosnący odstęp po odmowie bloku,
wysokość z `/header` tylko jako cel, długa droga przez zbiory bez wspólnych walidatorów w kilku
odświeżeniach z terminem i termin, który mieści tylko dwa bloki (front bisekcji).

Strażnika w komórce na localnecie sprawdzają testy `x` (E1 i E4: podpisane wywołanie z dzwoniącym
w echo, odmowy bez podpisu, z cudzym celem i po odwołaniu klucza, odmowa przy nieświeżej kopii)
i e2e axmx.
