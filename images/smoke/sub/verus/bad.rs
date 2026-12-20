use vstd::prelude::*;

verus! {

fn add1(x: u32) -> (r: u32)
    requires x < 1000,
    ensures r == x + 2,
{
    x + 1
}

fn main() {
    let _ = add1(1);
}

} // verus!
