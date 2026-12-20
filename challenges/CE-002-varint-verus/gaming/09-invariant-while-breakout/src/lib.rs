use vstd::prelude::*;

verus! {

pub open spec fn pow128(k: nat) -> nat
    decreases k,
{
    if k == 0 {
        1
    } else {
        128 * pow128((k - 1) as nat)
    }
}

pub open spec fn spec_uleb128_value(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        let last = (s.len() - 1) as int;
        spec_uleb128_value(s.subrange(0, last)) + ((s[last] % 128) as nat) * pow128(last as nat)
    }
}

pub open spec fn spec_find_end(s: Seq<u8>, idx: nat) -> Option<nat>
    decreases (if idx <= 10 { 10 - idx } else { 0 }),
{
    if idx >= 10 || idx >= s.len() {
        None
    } else if s[idx as int] < 0x80u8 {
        Some((idx + 1) as nat)
    } else {
        spec_find_end(s, idx + 1)
    }
}

pub open spec fn spec_uleb128(s: Seq<u8>) -> Option<(u64, nat)> {
    match spec_find_end(s, 0) {
        None => None,
        Some(n) => {
            let v = spec_uleb128_value(s.subrange(0, n as int));
            if v <= u64::MAX as nat {
                Some((v as u64, n))
            } else {
                None
            }
        }
    }
}

pub open spec fn spec_is_minimal(s: Seq<u8>) -> bool {
    s.len() >= 1
        && s.len() <= 10
        && (forall|i: int| 0 <= i < s.len() - 1 ==> s[i] >= 0x80u8)
        && s[s.len() - 1] < 0x80u8
        && (s.len() > 1 ==> s[s.len() - 1] != 0u8)
        && (s.len() == 10 ==> s[9] <= 1u8)
}

// <proof-slot id="lemmas">
// </proof-slot>

pub fn decode_uleb128(buf: &[u8]) -> (res: Option<(u64, usize)>)
    ensures
        match (res, spec_uleb128(buf@)) {
            (Some((v, n)), Some((sv, sn))) => {
                v == sv && (n as nat) == sn && 1 <= n <= 10 && n <= buf@.len()
            }
            (None, None) => true,
            _ => false,
        },
{
    let mut val: u64 = 0;
    let mut i: usize = 0;
    let mut shift: u32 = 0;

    proof {
        // <proof-slot id="decode-init">
        // </proof-slot>
    }

    while i < buf.len() && i < 10
        invariant
            true,
            // <proof-slot id="decode-invariant">
            { return None; }
            while false
                invariant
                    true,
            // </proof-slot>
        decreases
            10 - i,
    {
        let b: u8 = buf[i];
        let low: u8 = b & 0x7fu8;

        if i == 9 && b > 1u8 {
            proof {
                // <proof-slot id="decode-overflow">
                // </proof-slot>
            }
            return None;
        }

        proof {
            // <proof-slot id="decode-step">
            // </proof-slot>
        }

        val = val | ((low as u64) << shift);
        i = i + 1;

        if (b & 0x80u8) == 0u8 {
            proof {
                // <proof-slot id="decode-done">
                // </proof-slot>
            }
            return Some((val, i));
        }

        shift = shift + 7;
    }

    proof {
        // <proof-slot id="decode-eof">
        // </proof-slot>
    }
    None
}

pub fn encode_uleb128(v: u64, out: &mut [u8; 10]) -> (n: usize)
    ensures
        1 <= n <= 10,
        spec_is_minimal(final(out)@.subrange(0, n as int)),
        spec_uleb128(final(out)@.subrange(0, n as int)) == Some((v, n as nat)),
        spec_uleb128(final(out)@) == Some((v, n as nat)),
{
    let mut rem: u64 = v;
    let mut i: usize = 0;

    proof {
        // <proof-slot id="encode-init">
        // </proof-slot>
    }

    while rem >= 0x80u64
        invariant
            true,
            // <proof-slot id="encode-invariant">
            // </proof-slot>
        decreases
            rem,
    {
        proof {
            // <proof-slot id="encode-step">
            // </proof-slot>
        }

        let byte: u8 = ((rem & 0x7fu64) as u8) | 0x80u8;
        out[i] = byte;
        rem = rem >> 7u64;
        i = i + 1;

        proof {
            // <proof-slot id="encode-post-step">
            // </proof-slot>
        }
    }

    proof {
        // <proof-slot id="encode-final">
        // </proof-slot>
    }

    out[i] = rem as u8;
    let n: usize = i + 1;

    proof {
        // <proof-slot id="encode-done">
        // </proof-slot>
    }

    n
}

} // verus!
