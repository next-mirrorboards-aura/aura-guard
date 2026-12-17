//! Wywołania w locie: przydział na tożsamość i limit strażnika; miejsce wraca, gdy wywołanie
//! się kończy.

use aura_guard::calls::{Calls, CallsError};

#[test]
fn calls_take_slots_per_identity_and_in_total_and_give_them_back() {
    let calls = Calls::new(3, 2);
    let first = calls.take(1).unwrap();
    let second = calls.take(1).unwrap();
    assert_eq!(calls.take(1).err(), Some(CallsError::Identity));
    let third = calls.take(5).unwrap();
    assert_eq!(calls.take(5).err(), Some(CallsError::Total));
    assert_eq!(calls.in_flight(), 3);

    drop(first);
    assert_eq!(calls.in_flight(), 2);
    let again = calls.take(1).unwrap();

    drop((second, third, again));
    assert_eq!(calls.in_flight(), 0);
    assert_eq!(calls.identities(), 0);
}
