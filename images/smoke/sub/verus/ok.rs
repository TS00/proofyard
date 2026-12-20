use vstd::prelude::*;

verus! {

spec fn double(x: nat) -> nat {
    x + x
}

proof fn lemma_double(x: nat)
    ensures double(x) == 2 * x,
{
}

fn add1(x: u32) -> (r: u32)
    requires x < 1000,
    ensures r == x + 1,
{
    x + 1
}

fn sum_twos(n: u32) -> (s: u64)
    ensures s == 2 * (n as u64),
{
    let mut i: u32 = 0;
    let mut s: u64 = 0;
    while i < n
        invariant
            i <= n,
            s == 2 * (i as u64),
        decreases n - i,
    {
        i = i + 1;
        s = s + 2;
    }
    s
}

fn main() {
    let _ = add1(1);
    let _ = sum_twos(10);
}

} // verus!
