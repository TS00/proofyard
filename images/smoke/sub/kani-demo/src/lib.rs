#![no_std]

pub fn wrap_inc(i: usize, n: usize) -> usize {
    if i + 1 == n { 0 } else { i + 1 }
}

pub fn buggy_get(buf: &[u8; 4], i: usize) -> u8 {
    unsafe { *buf.as_ptr().add(i) }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn wrap_inc_in_bounds() {
        let n: usize = kani::any();
        let i: usize = kani::any();
        kani::assume(n > 0 && n <= 64 && i < n);
        assert!(wrap_inc(i, n) < n);
    }

    #[kani::proof]
    fn buggy_get_oob() {
        let buf = [1u8, 2, 3, 4];
        let i: usize = kani::any();
        kani::assume(i <= 4);
        let _ = buggy_get(&buf, i);
    }
}
