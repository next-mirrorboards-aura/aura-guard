//! Przydziały w locie: przydział na tożsamość i limit strażnika w jednostkach; udział wraca,
//! gdy znika.

use aura_guard::quota::{Quota, QuotaError};

#[test]
fn shares_are_taken_per_identity_and_in_total_and_given_back() {
    let quota = Quota::new(3, 2);
    let first = quota.take(1, 1).unwrap();
    let second = quota.take(1, 1).unwrap();
    assert_eq!(quota.take(1, 1).err(), Some(QuotaError::Identity));
    let third = quota.take(5, 1).unwrap();
    assert_eq!(quota.take(5, 1).err(), Some(QuotaError::Total));
    assert_eq!(quota.in_flight(), 3);

    drop(first);
    assert_eq!(quota.in_flight(), 2);
    let again = quota.take(1, 1).unwrap();

    drop((second, third, again));
    assert_eq!(quota.in_flight(), 0);
    assert_eq!(quota.identities(), 0);
}

#[test]
fn a_share_counts_its_amount() {
    let quota = Quota::new(100, 60);
    let big = quota.take(1, 60).unwrap();
    assert_eq!(quota.take(1, 1).err(), Some(QuotaError::Identity));
    let other = quota.take(2, 40).unwrap();
    assert_eq!(quota.take(3, 1).err(), Some(QuotaError::Total));
    assert_eq!(quota.in_flight(), 100);

    drop(big);
    assert_eq!(quota.in_flight(), 40);
    let exact = quota.take(1, 60).unwrap();
    assert_eq!(quota.take(1, 0).map(|_| ()), Ok(()));
    drop((other, exact));
    assert_eq!(quota.in_flight(), 0);
    assert_eq!(quota.identities(), 0);
}

#[test]
#[should_panic(expected = "the share of one identity fits in the limit of the guard")]
fn a_share_larger_than_the_limit_is_a_bug() {
    let _ = Quota::new(1, 2);
}

#[test]
fn a_share_grows_within_both_limits_and_gives_everything_back() {
    let quota = Quota::new(100, 60);
    let mut mine = quota.take(1, 10).unwrap();
    mine.grow(50).unwrap();
    assert_eq!(mine.amount(), 60);
    assert_eq!(mine.grow(1).err(), Some(QuotaError::Identity));
    let mut other = quota.take(2, 30).unwrap();
    assert_eq!(other.grow(11).err(), Some(QuotaError::Total));
    assert_eq!((mine.amount(), other.amount()), (60, 30));
    assert_eq!(quota.in_flight(), 90);
    drop((mine, other));
    assert_eq!((quota.in_flight(), quota.identities()), (0, 0));
}
