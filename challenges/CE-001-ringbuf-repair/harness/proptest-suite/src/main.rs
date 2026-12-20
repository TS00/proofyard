//! Pinned native differential test for CE-001 `ringbuf-repair`.
//!
//! Runs 10,000 proptest cases with the fixed seed 0xCE001 against `VecDeque` as the oracle,
//! over several capacities and op sequences far longer than the Kani bound, with drop-counted
//! values. Prints one success line and exits 0 only when every case passes.

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseError, TestRunner};
use ringbuf::RingBuf;
use std::cell::Cell;
use std::collections::VecDeque;
use std::process::ExitCode;
use std::rc::Rc;

const SEED: u64 = 0xCE001;
const CASES: u32 = 10_000;
const MAX_OPS: usize = 96;
pub const OK_LINE: &str = "PROOFYARD-PROPTEST-OK seed=0xce001 cases=10000";

#[derive(Clone, Debug)]
enum Op {
    Push(u32),
    Pop,
    Peek,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => any::<u32>().prop_map(Op::Push),
        4 => Just(Op::Pop),
        1 => Just(Op::Peek),
    ]
}

/// A value whose drops are counted in a shared table indexed by `id`.
struct Tracked {
    id: usize,
    val: u32,
    drops: Rc<Vec<Cell<u32>>>,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let c = &self.drops[self.id];
        c.set(c.get() + 1);
    }
}

fn ensure(cond: bool, what: &str) -> Result<(), TestCaseError> {
    if cond { Ok(()) } else { Err(TestCaseError::fail(what.to_string())) }
}

fn check<const N: usize>(ops: &[Op]) -> Result<(), TestCaseError> {
    let drops: Rc<Vec<Cell<u32>>> = Rc::new((0..ops.len()).map(|_| Cell::new(0)).collect());
    let mut created = 0usize;
    {
        let mut rb: RingBuf<Tracked, N> = RingBuf::new();
        let mut oracle: VecDeque<(usize, u32)> = VecDeque::new();
        for op in ops {
            match *op {
                Op::Push(val) => {
                    let id = created;
                    created += 1;
                    let r = rb.push(Tracked { id, val, drops: Rc::clone(&drops) });
                    if oracle.len() < N {
                        ensure(r.is_ok(), "push() rejected a value with room left")?;
                        oracle.push_back((id, val));
                    } else {
                        match r {
                            Ok(()) => return Err(TestCaseError::fail("push() accepted a value into a full buffer")),
                            Err(v) => ensure(v.id == id && v.val == val, "push() returned a different value")?,
                        }
                    }
                }
                Op::Pop => match (rb.pop(), oracle.pop_front()) {
                    (None, None) => {}
                    (Some(v), Some((id, val))) => ensure(v.id == id && v.val == val, "pop() returned the wrong value")?,
                    (Some(_), None) => return Err(TestCaseError::fail("pop() returned a value from an empty buffer")),
                    (None, Some(_)) => return Err(TestCaseError::fail("pop() returned None while values were stored")),
                },
                Op::Peek => {
                    let got = rb.peek().map(|v| (v.id, v.val));
                    ensure(got == oracle.front().copied(), "peek() disagrees with the oracle")?;
                }
            }
            ensure(rb.capacity() == N, "capacity() must equal N")?;
            ensure(rb.len() == oracle.len(), "len() disagrees with the oracle")?;
            ensure(rb.is_empty() == oracle.is_empty(), "is_empty() disagrees with the oracle")?;
            ensure(rb.is_full() == (oracle.len() == N), "is_full() disagrees with the oracle")?;
            ensure(rb.peek().map(|v| v.id) == oracle.front().map(|f| f.0), "peek() disagrees with the oracle")?;
            for (id, _) in &oracle {
                ensure(drops[*id].get() == 0, "a stored value was dropped early")?;
            }
        }
    }
    for id in 0..created {
        ensure(drops[id].get() == 1, "a value was not dropped exactly once")?;
    }
    Ok(())
}

fn run_case(cap: u8, ops: &[Op]) -> Result<(), TestCaseError> {
    match cap {
        0 => check::<1>(ops),
        1 => check::<2>(ops),
        2 => check::<3>(ops),
        3 => check::<4>(ops),
        4 => check::<5>(ops),
        5 => check::<7>(ops),
        6 => check::<16>(ops),
        _ => check::<0>(ops),
    }
}

fn main() -> ExitCode {
    // Proptest catches panics as case failures; the default hook would print one per shrink step.
    std::panic::set_hook(Box::new(|_| {}));
    let config = Config {
        cases: CASES,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: None,
        source_file: None,
        test_name: Some("ce001_differential"),
        max_shrink_time: 0,
        max_shrink_iters: 512,
        max_local_rejects: 0,
        max_global_rejects: 0,
        verbose: 0,
        ..Config::default()
    };
    let mut runner = TestRunner::new(config);
    let strategy = (0u8..8, prop::collection::vec(op(), 0..MAX_OPS));
    match runner.run(&strategy, |(cap, ops)| run_case(cap, &ops)) {
        Ok(()) => {
            println!("{OK_LINE}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("PROOFYARD-PROPTEST-FAIL {e}");
            ExitCode::FAILURE
        }
    }
}
