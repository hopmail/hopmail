//! KEY.6, as far as types can show it.

use std::fmt::Debug;
use std::marker::PhantomData;

use crate::{
    AccountKey, Key, Keyring, KeyringFile, Opener, RecoveryFile, RecoveryKey, RootKey, RootKeys,
    Sealer,
};

struct Probe<T>(PhantomData<T>);

trait Hidden {
    const SHOWN: bool = false;
}

impl<T> Hidden for Probe<T> {}

impl<T: Debug> Probe<T> {
    // Found before the trait's, where `T` has a `Debug`.
    const SHOWN: bool = true;
}

#[test]
fn nothing_that_holds_a_key_can_be_shown() {
    macro_rules! hidden {
        ($($t:ty),+) => { [$((stringify!($t), Probe::<$t>::SHOWN)),+] };
    }
    const { assert!(Probe::<u8>::SHOWN) };
    for (name, shown) in hidden![
        Key,
        RootKey,
        RecoveryKey,
        AccountKey,
        Keyring,
        KeyringFile,
        RootKeys,
        RecoveryFile,
        Sealer,
        Opener
    ] {
        assert!(!shown, "{name}");
    }
}
