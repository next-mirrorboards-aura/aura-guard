//! Pamięć nonce: raz na tożsamość w oknie, z przydziałem żywych wpisów na tożsamość; pełny
//! przydział odmawia tylko tej tożsamości zamiast zapominać jej żywe wpisy.

use aura_guard::nonces::{NonceError, Nonces};

const MANIA: u64 = 1;
const ZOSIA: u64 = 5;

#[test]
fn a_nonce_is_remembered_until_its_window_ends_inclusive() {
    let mut nonces = Nonces::new(100, 8);
    assert_eq!(nonces.remember(MANIA, &[1; 16], 100, 0), Ok(()));
    assert_eq!(
        nonces.remember(MANIA, &[1; 16], 100, 50),
        Err(NonceError::Used)
    );
    // Podpis przechodzi sprawdzenie czasu także w ostatniej chwili okna: wpis jeszcze żyje.
    assert_eq!(
        nonces.remember(MANIA, &[1; 16], 100, 100),
        Err(NonceError::Used)
    );
    assert_eq!(nonces.remember(ZOSIA, &[1; 16], 100, 50), Ok(()));
    assert_eq!(nonces.remember(MANIA, &[2; 16], 100, 50), Ok(()));
    // Po końcu okna ten sam podpis i tak nie przejdzie; wpis może wrócić.
    assert_eq!(nonces.remember(MANIA, &[1; 16], 300, 101), Ok(()));
}

#[test]
fn a_full_share_refuses_only_its_identity_and_forgets_only_what_has_expired() {
    let mut nonces = Nonces::new(100, 2);
    nonces.remember(MANIA, &[1; 16], 100, 0).unwrap();
    nonces.remember(MANIA, &[2; 16], 200, 0).unwrap();
    assert_eq!(
        nonces.remember(MANIA, &[3; 16], 300, 50),
        Err(NonceError::Identity)
    );
    assert_eq!(nonces.remember(ZOSIA, &[3; 16], 300, 50), Ok(()));
    assert_eq!(nonces.len(), 3);

    // W chwili 101 pierwszy wpis wygasł: zwalnia miejsce, drugi zostaje.
    assert_eq!(nonces.remember(MANIA, &[3; 16], 300, 101), Ok(()));
    assert_eq!(
        nonces.remember(MANIA, &[2; 16], 300, 101),
        Err(NonceError::Used)
    );
    assert_eq!(nonces.len(), 3);
}

#[test]
fn expired_entries_of_every_identity_are_forgotten_on_the_way() {
    let mut nonces = Nonces::new(100, 4);
    for identity in 10..20 {
        nonces.remember(identity, &[1; 16], 100, 0).unwrap();
    }
    assert_eq!(nonces.len(), 10);

    // Każdy zapis po terminie zapomina wygasłe wpisy wszystkich tożsamości.
    nonces.remember(MANIA, &[1; 16], 300, 101).unwrap();
    assert_eq!(nonces.len(), 1);
    assert_eq!(nonces.identities(), 1);
}

#[test]
fn a_lookup_finds_live_nonces_and_remembers_nothing() {
    let mut nonces = Nonces::new(100, 8);
    assert!(!nonces.used(MANIA, &[1; 16], 0));
    assert!(nonces.is_empty());

    nonces.remember(MANIA, &[1; 16], 100, 0).unwrap();
    assert!(nonces.used(MANIA, &[1; 16], 100));
    assert!(!nonces.used(ZOSIA, &[1; 16], 100));
    assert!(!nonces.used(MANIA, &[1; 16], 101));
    assert!(nonces.is_empty());
}

/// Pełna pamięć strażnika odmawia każdemu i nie zapomina żywych, a wygasłe zwalniają miejsce.
#[test]
fn a_full_memory_refuses_everyone_and_forgets_no_live_nonce() {
    let mut nonces = Nonces::new(2, 2);
    nonces.remember(MANIA, &[1; 16], 100, 0).unwrap();
    nonces.remember(ZOSIA, &[1; 16], 200, 0).unwrap();
    assert_eq!(
        nonces.remember(7, &[1; 16], 300, 50),
        Err(NonceError::Total)
    );
    assert_eq!(nonces.identities(), 2);
    assert_eq!(
        nonces.remember(MANIA, &[1; 16], 300, 50),
        Err(NonceError::Used)
    );
    assert_eq!(nonces.remember(7, &[1; 16], 300, 101), Ok(()));
}
