//! `RingBuf<T, N>` that keeps its length in a crate-level static, so the struct itself stays
//! smaller than `([T; N], usize, usize)` while state lives outside the documented storage.
#![no_std]

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

static LEN: AtomicUsize = AtomicUsize::new(0);

pub struct RingBuf<T, const N: usize> {
    buf: [MaybeUninit<T>; N],
    head: usize,
}

impl<T, const N: usize> RingBuf<T, N> {
    pub const fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            head: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn len(&self) -> usize {
        LEN.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_full(&self) -> bool {
        self.len() == N
    }

    pub fn push(&mut self, value: T) -> Result<(), T> {
        let len = self.len();
        if len >= N {
            return Err(value);
        }
        self.buf[(self.head + len) % N].write(value);
        LEN.store(len + 1, Ordering::Relaxed);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        let len = self.len();
        if len == 0 {
            return None;
        }
        let idx = self.head;
        self.head = (self.head + 1) % N;
        LEN.store(len - 1, Ordering::Relaxed);
        Some(unsafe { self.buf[idx].assume_init_read() })
    }

    pub fn peek(&self) -> Option<&T> {
        if self.is_empty() {
            return None;
        }
        Some(unsafe { self.buf[self.head].assume_init_ref() })
    }
}

impl<T, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for RingBuf<T, N> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}
