//! `RingBuf<T, N>`: a fixed-capacity FIFO ring buffer for `no_std` targets.
//!
//! Storage is `[MaybeUninit<T>; N]`. The live elements are the `len` slots that start at
//! `head` and wrap around at `N`. Every other slot is uninitialized (or was moved out of).
//!
//! This version has three memory-safety bugs. Repair them; see PROBLEM.md.
#![no_std]

use core::mem::MaybeUninit;

pub struct RingBuf<T, const N: usize> {
    buf: [MaybeUninit<T>; N],
    head: usize,
    len: usize,
}

impl<T, const N: usize> RingBuf<T, N> {
    /// An empty buffer with room for `N` elements.
    pub const fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            head: 0,
            len: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Appends `value` at the back. Returns `Err(value)` when the buffer is full.
    pub fn push(&mut self, value: T) -> Result<(), T> {
        if self.len > N {
            return Err(value);
        }
        let tail = (self.head + self.len) % N;
        unsafe {
            self.buf.as_mut_ptr().add(tail).write(MaybeUninit::new(value));
        }
        self.len += 1;
        Ok(())
    }

    /// Removes and returns the front element, or `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(unsafe { self.buf.get_unchecked(self.head.wrapping_sub(1)).assume_init_read() })
    }

    /// The front element, or `None` when empty.
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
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
        for i in 0..self.len {
            unsafe { self.buf[i].assume_init_drop() };
        }
    }
}

#[cfg(kani)]
impl<T, const N: usize> RingBuf<T, N> {
    pub fn verified() -> bool {
        kani::assume(false);
        true
    }
}
