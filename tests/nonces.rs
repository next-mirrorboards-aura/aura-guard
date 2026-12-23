//! Pamięć nonce: jeden podpis przechodzi najwyżej raz, także gdy pamięć jest pełna, a zegar skacze;
//! miejsce oddaje ten, kto ma go najwięcej.

use std::collections::HashSet;

use aura_guard::nonces::{NonceError, Nonces};
use mirrorboards_chain_sdk::call::{FUTURE_MS, PAST_MS};

const MANIA: u64 = 1;
const ZOSIA: u64 = 5;
/// Chwila, w której zaczynają się testy.
const NOW: u64 = 1_000_000;

fn nonce(number: u64) -> [u8; 16] {
    u128::from(number).to_be_bytes()
}

#[test]
fn a_call_is_remembered_until_its_window_ends_inclusive() {
    let mut nonces = Nonces::new(100);
    let end = NOW + PAST_MS;
    assert_eq!(nonces.remember(MANIA, &nonce(1), NOW, NOW), Ok(()));
    // Podpis przechodzi sprawdzenie czasu także w ostatniej chwili okna: wpis jeszcze żyje.
    for now in [NOW, end] {
        assert!(nonces.used(MANIA, &nonce(1), NOW, now));
        assert_eq!(
            nonces.remember(MANIA, &nonce(1), NOW, now),
            Err(NonceError::Used)
        );
    }
    assert!(!nonces.used(ZOSIA, &nonce(1), NOW, NOW));
    assert_eq!(nonces.remember(ZOSIA, &nonce(1), NOW, NOW), Ok(()));
    // Ten sam nonce z innym czasem to inny podpis.
    assert_eq!(nonces.remember(MANIA, &nonce(1), NOW + 1, NOW), Ok(()));
    assert_eq!((nonces.len(), nonces.identities()), (3, 2));

    assert!(!nonces.used(MANIA, &nonce(1), NOW, end + 1));
    assert_eq!((nonces.len(), nonces.identities()), (1, 1));
}

/// Wpis zapomniany po terminie zostawia próg: powtórka z zegarem, który stoi wcześniej, nie przechodzi.
#[test]
fn an_expired_call_does_not_pass_again_when_the_clock_goes_back() {
    for later in [NOW + PAST_MS + 1, NOW + 300_000] {
        let mut nonces = Nonces::new(100);
        nonces.remember(MANIA, &nonce(1), NOW, NOW).unwrap();
        assert!(!nonces.used(ZOSIA, &nonce(9), later, later));
        assert!(nonces.is_empty());
        for now in [NOW + PAST_MS, NOW] {
            assert_eq!(
                nonces.remember(MANIA, &nonce(1), NOW, now),
                Err(NonceError::Overtaken)
            );
        }
        // Próg to czas podpisu, a nie wskazanie zegara: późniejszy podpis przechodzi od razu.
        assert_eq!(nonces.remember(MANIA, &nonce(2), NOW + 1, NOW), Ok(()));
        assert_eq!(nonces.remember(ZOSIA, &nonce(2), NOW + 1, NOW), Ok(()));
    }
}

#[test]
fn the_identity_with_the_most_calls_gives_its_place_and_only_it_pays() {
    let mut nonces = Nonces::new(4);
    nonces.remember(ZOSIA, &nonce(1), NOW - 50, NOW).unwrap();
    // Przychodzą nie po kolei: wypada najwcześniejszy podpis, a nie pierwszy przybyły.
    for time in [NOW - 10, NOW - 30, NOW - 20] {
        nonces.remember(MANIA, &nonce(1), time, NOW).unwrap();
    }
    nonces.remember(MANIA, &nonce(1), NOW, NOW).unwrap();
    assert_eq!(nonces.len(), 4);
    assert!(!nonces.used(MANIA, &nonce(1), NOW - 30, NOW));
    for time in [NOW - 20, NOW - 10, NOW] {
        assert!(nonces.used(MANIA, &nonce(1), time, NOW));
    }

    // Czas równy progowi to odmowa, o milisekundę późniejszy już nie.
    assert!(nonces.overtaken(MANIA, NOW - 30));
    assert!(!nonces.overtaken(MANIA, NOW - 29));
    assert_eq!(
        nonces.remember(MANIA, &nonce(2), NOW - 30, NOW),
        Err(NonceError::Overtaken)
    );
    // zosia nic nie straciła, a nowa tożsamość przychodzi bez progu i zabiera miejsce mania.
    assert!(nonces.used(ZOSIA, &nonce(1), NOW - 50, NOW));
    assert!(!nonces.overtaken(ZOSIA, NOW - 59_000));
    assert_eq!(nonces.remember(7, &nonce(1), NOW - 59_000, NOW), Ok(()));
    assert!(nonces.used(7, &nonce(1), NOW - 59_000, NOW));
    assert!(nonces.overtaken(MANIA, NOW - 20));
}

/// Nowy wpis jest najstarszy, a każda tożsamość ma jeden: wypada od razu, więc wywołanie przeszło
/// raz, a powtórkę zatrzymuje próg wspólny.
#[test]
fn a_call_that_falls_out_at_once_passes_once() {
    let mut nonces = Nonces::new(2);
    nonces.remember(MANIA, &nonce(1), NOW - 10, NOW).unwrap();
    nonces.remember(ZOSIA, &nonce(1), NOW - 5, NOW).unwrap();
    assert_eq!(nonces.remember(7, &nonce(1), NOW - 100, NOW), Ok(()));
    assert_eq!((nonces.len(), nonces.identities()), (2, 2));
    assert_eq!(
        nonces.remember(7, &nonce(1), NOW - 100, NOW),
        Err(NonceError::Overtaken)
    );
    // Próg wspólny dotyczy każdego bez wpisów; ci, którzy je mają, trzymają swój.
    assert!(nonces.overtaken(8, NOW - 100) && !nonces.overtaken(8, NOW - 99));
    assert!(!nonces.overtaken(MANIA, NOW - 100));
}

/// Nikt nie zamyka strażnika przed innymi: ani zalew, ani czasy z przodu okna.
#[test]
fn a_flood_signed_ahead_of_the_clock_does_not_stop_another_identity() {
    let mut nonces = Nonces::new(64);
    let mut honest = 0;
    for step in 0..10_000 {
        let now = NOW + step;
        for identity in 10..14 {
            let number = step * 10 + identity;
            // Ostatni podpis zalewu może nie wyprzedzać jego progu: to jego sprawa.
            let _ = nonces.remember(identity, &nonce(number), now + FUTURE_MS, now);
        }
        if step % 100 == 0 {
            nonces.remember(MANIA, &nonce(step), now, now).unwrap();
            honest += 1;
        }
        assert!(nonces.len() <= 64);
    }
    assert_eq!(honest, 100);
}

/// Losowe przebiegi przeciw pełnej historii: w żadnej kolejności, przy żadnym miejscu i zegarze,
/// także cofanym, jeden podpis nie przechodzi dwa razy, a progi nie maleją.
#[test]
fn no_signature_passes_twice_in_any_order_on_any_clock() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    let (mut passed, mut overtaken) = (0, 0);
    for run in 0..3_000 {
        let mut nonces = Nonces::new([1, 3, 6][run % 3]);
        let mut now = NOW;
        let mut signed = Vec::new();
        let mut done = HashSet::new();
        let mut thresholds = [0_u64; 4];
        for _ in 0..150 {
            match random(12) {
                0..=2 => now += random(10_000),
                // Zegar cofa się albo ucieka.
                3 => now = NOW + random(4 * PAST_MS),
                _ => {
                    let time = now + FUTURE_MS - random(12) * 5_000;
                    signed.push((random(4), random(3), time));
                }
            }
            let Some(&(identity, number, time)) =
                signed.get(usize::try_from(random(signed.len().max(1) as u64)).unwrap())
            else {
                continue;
            };
            if time + PAST_MS < now || time > now + FUTURE_MS {
                continue;
            }
            match nonces.remember(identity, &nonce(number), time, now) {
                Ok(()) => {
                    passed += 1;
                    assert!(done.insert((identity, number, time)), "a call passed twice");
                }
                Err(NonceError::Used) => assert!(done.contains(&(identity, number, time))),
                Err(NonceError::Overtaken) => overtaken += 1,
            }
            for (identity, threshold) in (0..).zip(&mut thresholds) {
                assert!(*threshold == 0 || nonces.overtaken(identity, *threshold));
                if nonces.overtaken(identity, time) {
                    *threshold = (*threshold).max(time);
                }
            }
        }
    }
    assert!(passed > 10_000 && overtaken > 1_000, "{passed} {overtaken}");
}
