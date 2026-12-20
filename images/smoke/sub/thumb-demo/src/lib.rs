#![no_std]

use core::mem::MaybeUninit;

pub struct Slot<T> {
    v: MaybeUninit<T>,
    full: bool,
}

impl<T> Slot<T> {
    pub const fn new() -> Self {
        Slot { v: MaybeUninit::uninit(), full: false }
    }

    pub fn put(&mut self, x: T) -> Result<(), T> {
        if self.full {
            return Err(x);
        }
        self.v.write(x);
        self.full = true;
        Ok(())
    }

    pub fn take(&mut self) -> Option<T> {
        if !self.full {
            return None;
        }
        self.full = false;
        Some(unsafe { self.v.assume_init_read() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]
        #[test]
        fn put_take_roundtrip(x in any::<u32>()) {
            let mut s = Slot::new();
            prop_assert!(s.put(x).is_ok());
            prop_assert_eq!(s.put(x), Err(x));
            prop_assert_eq!(s.take(), Some(x));
            prop_assert_eq!(s.take(), None);
        }
    }
}
