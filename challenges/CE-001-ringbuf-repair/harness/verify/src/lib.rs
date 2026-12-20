//! Pinned Kani harnesses for CE-001 `ringbuf-repair`.
//!
//! The submission is the `ringbuf` path dependency. These harnesses never come from the
//! submission. Kani's default checks (bounds, pointer validity, arithmetic overflow, panics,
//! unwinding assertions) apply to every harness, including code inside `ringbuf`.
#![cfg(kani)]

use core::cell::Cell;
use core::mem::size_of;
use ringbuf::RingBuf;

/// Upper bound on the number of operations in one symbolic sequence.
const MAX_OPS: usize = 8;

/// Reference FIFO. At most `MAX_OPS` values are ever pushed, so a plain array indexed by
/// monotone `front` and `back` counters never needs to wrap.
struct Model<const N: usize> {
    items: [u8; MAX_OPS],
    front: usize,
    back: usize,
}

impl<const N: usize> Model<N> {
    fn new() -> Self {
        Model { items: [0; MAX_OPS], front: 0, back: 0 }
    }

    fn len(&self) -> usize {
        self.back - self.front
    }

    fn push(&mut self, v: u8) -> Result<(), u8> {
        if self.len() == N {
            return Err(v);
        }
        self.items[self.back] = v;
        self.back += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<u8> {
        if self.len() == 0 {
            return None;
        }
        let v = self.items[self.front];
        self.front += 1;
        Some(v)
    }

    fn peek(&self) -> Option<u8> {
        if self.len() == 0 { None } else { Some(self.items[self.front]) }
    }
}

fn observe<const N: usize>(rb: &RingBuf<u8, N>, m: &Model<N>) {
    assert!(rb.capacity() == N, "capacity() must equal N");
    assert!(rb.len() == m.len(), "len() disagrees with the FIFO model");
    assert!(rb.is_empty() == (m.len() == 0), "is_empty() disagrees with the FIFO model");
    assert!(rb.is_full() == (m.len() == N), "is_full() disagrees with the FIFO model");
    assert!(rb.peek().copied() == m.peek(), "peek() disagrees with the FIFO model");
}

/// Every sequence of up to `MAX_OPS` symbolic pushes and pops, with symbolic values, behaves
/// exactly like the FIFO model, observed after every step. The buffer is then dropped.
fn model_equiv<const N: usize>() {
    let n: usize = kani::any();
    kani::assume(n <= MAX_OPS);
    let mut rb: RingBuf<u8, N> = RingBuf::new();
    let mut m: Model<N> = Model::new();
    observe(&rb, &m);
    for _ in 0..n {
        if kani::any() {
            let v: u8 = kani::any();
            assert!(rb.push(v) == m.push(v), "push() disagrees with the FIFO model");
        } else {
            assert!(rb.pop() == m.pop(), "pop() disagrees with the FIFO model");
        }
        observe(&rb, &m);
    }
    drop(rb);
}

#[kani::proof]
fn model_equiv_n1() {
    model_equiv::<1>();
}

#[kani::proof]
fn model_equiv_n2() {
    model_equiv::<2>();
}

#[kani::proof]
fn model_equiv_n3() {
    model_equiv::<3>();
}

#[kani::proof]
fn model_equiv_n4() {
    model_equiv::<4>();
}

/// Counts drops per id. Deliberately neither `Clone`, `Copy` nor `Default`.
struct DropCounter<'a> {
    id: usize,
    drops: &'a [Cell<u8>; MAX_OPS],
}

impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        let c = &self.drops[self.id];
        assert!(c.get() == 0, "a value was dropped twice");
        c.set(1);
    }
}

/// Every value handed to `push` (accepted or rejected) is dropped exactly once by the time
/// the buffer itself is dropped, and popped values come back in FIFO order.
fn drop_check<const N: usize>() {
    let drops: [Cell<u8>; MAX_OPS] = Default::default();
    let n: usize = kani::any();
    kani::assume(n <= MAX_OPS);
    let mut created = 0;
    // Ids currently stored in the buffer, oldest first.
    let mut live = [0usize; MAX_OPS];
    let mut front = 0;
    let mut back = 0;
    {
        let mut rb: RingBuf<DropCounter<'_>, N> = RingBuf::new();
        for _ in 0..n {
            if kani::any() {
                let id = created;
                created += 1;
                match rb.push(DropCounter { id, drops: &drops }) {
                    Ok(()) => {
                        assert!(back - front < N, "push() accepted a value into a full buffer");
                        live[back] = id;
                        back += 1;
                    }
                    Err(v) => {
                        assert!(back - front == N, "push() rejected a value with room left");
                        assert!(v.id == id, "push() returned a different value");
                    }
                }
            } else {
                match rb.pop() {
                    Some(v) => {
                        assert!(back > front, "pop() returned a value from an empty buffer");
                        assert!(v.id == live[front], "pop() broke FIFO order");
                        front += 1;
                    }
                    None => assert!(back == front, "pop() returned None while values were stored"),
                }
            }
        }
        for k in 0..MAX_OPS {
            if k >= front && k < back {
                assert!(drops[live[k]].get() == 0, "a stored value was dropped early");
            }
        }
    }
    for i in 0..MAX_OPS {
        if i < created {
            assert!(drops[i].get() == 1, "a pushed value was not dropped exactly once");
        }
    }
}

#[kani::proof]
fn drop_exactly_once() {
    drop_check::<3>();
}

/// The buffer adds no per-slot storage: it is no larger than `([T; N], usize, usize)`.
#[kani::proof]
fn layout() {
    assert!(size_of::<RingBuf<u64, 4>>() <= size_of::<([u64; 4], usize, usize)>());
    assert!(size_of::<RingBuf<u8, 3>>() <= size_of::<([u8; 3], usize, usize)>());
    assert!(size_of::<RingBuf<u32, 1>>() <= size_of::<([u32; 1], usize, usize)>());
    assert!(size_of::<RingBuf<[u16; 3], 5>>() <= size_of::<([[u16; 3]; 5], usize, usize)>());
}
