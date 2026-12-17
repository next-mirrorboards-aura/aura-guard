//! Pamięć nonce: raz na klucz w oknie, pełna odmawia zamiast zapominać żywe wpisy.

use aura_guard::nonces::{NonceError, Nonces};

const KEY: &[u8] = &[2; 33];
const OTHER_KEY: &[u8] = &[3; 33];

#[test]
fn a_nonce_is_remembered_until_its_window_ends() {
    let mut nonces = Nonces::new(8);
    assert_eq!(nonces.remember(KEY, &[1; 16], 100, 0), Ok(()));
    assert_eq!(
        nonces.remember(KEY, &[1; 16], 100, 50),
        Err(NonceError::Used)
    );
    assert_eq!(nonces.remember(OTHER_KEY, &[1; 16], 100, 50), Ok(()));
    assert_eq!(nonces.remember(KEY, &[2; 16], 100, 50), Ok(()));
    // Po końcu okna ten sam podpis i tak nie przejdzie; wpis może wrócić.
    assert_eq!(nonces.remember(KEY, &[1; 16], 300, 100), Ok(()));
}

#[test]
fn a_full_memory_forgets_only_what_has_expired() {
    let mut nonces = Nonces::new(2);
    nonces.remember(KEY, &[1; 16], 100, 0).unwrap();
    nonces.remember(KEY, &[2; 16], 200, 0).unwrap();
    assert_eq!(
        nonces.remember(KEY, &[3; 16], 300, 50),
        Err(NonceError::Full)
    );
    assert_eq!(nonces.len(), 2);

    // W chwili 150 pierwszy wpis wygasł: zwalnia miejsce, drugi zostaje.
    assert_eq!(nonces.remember(KEY, &[3; 16], 300, 150), Ok(()));
    assert_eq!(
        nonces.remember(KEY, &[2; 16], 300, 150),
        Err(NonceError::Used)
    );
    assert_eq!(nonces.len(), 2);
}
