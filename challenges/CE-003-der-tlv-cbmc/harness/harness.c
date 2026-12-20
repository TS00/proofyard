/*
 * CE-003 CBMC harness. Pinned; never taken from a submission.
 *
 * Input space: len in 0..12, a buffer of exactly len nondeterministic bytes (so any read past
 * len is an out-of-bounds read of the object), plus the NULL buf and NULL out cases.
 * Every property below is identified by its description string; run.py groups them into
 * check ids (spec_*, cbmc_memory_safety, cbmc_unwind).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "der.h"

#define MAX_LEN 12

/* Independent specification oracle (64-bit arithmetic, no shared code with the parser). */
static int spec_parse(const uint8_t *buf, size_t len, uint64_t *hdr, uint64_t *vlen)
{
    uint64_t n;
    uint64_t v;
    uint64_t i;

    if (len < 2) {
        return 0;
    }
    if ((buf[0] & 0x1f) == 0x1f) {
        return 0;
    }
    if (buf[1] < 0x80) {
        *hdr = 2;
        *vlen = buf[1];
    } else {
        n = (uint64_t)(buf[1] & 0x7f);
        if (n == 0 || n > 4 || 2 + n > len) {
            return 0;
        }
        if (buf[2] == 0) {
            return 0;
        }
        v = 0;
        for (i = 0; i < n; i++) {
            v = v * 256 + buf[2 + i];
        }
        if (n == 1 && v < 0x80) {
            return 0;
        }
        *hdr = 2 + n;
        *vlen = v;
    }
    return (*hdr + *vlen <= (uint64_t)len);
}

int main(void)
{
    size_t len;
    unsigned sel;
    uint8_t *buf;
    uint8_t orig[MAX_LEN];
    size_t i;
    int unchanged = 1;
    der_tlv_t tlv;
    der_tlv_t *out;
    uint64_t exp_hdr = 0;
    uint64_t exp_vlen = 0;
    int valid;
    int rc;

    __CPROVER_assume(len <= MAX_LEN);
    __CPROVER_assume(sel < 8);

    buf = (sel == 0) ? NULL : (uint8_t *)malloc(len);
    out = (sel == 1) ? NULL : &tlv;

    if (buf != NULL) {
        for (i = 0; i < len; i++) {
            orig[i] = buf[i];
        }
    }

    rc = der_read_tlv(buf, len, out);

    if (buf == NULL || out == NULL) {
        __CPROVER_assert(rc == -1, "spec_reject_malformed");
        return 0;
    }

    for (i = 0; i < len; i++) {
        unchanged = unchanged && buf[i] == orig[i];
    }
    __CPROVER_assert(unchanged, "spec_input_unmodified");

    valid = spec_parse(orig, len, &exp_hdr, &exp_vlen);
    __CPROVER_assert(valid || rc == -1, "spec_reject_malformed");
    __CPROVER_assert(!valid || rc == 0, "spec_accept_valid");

    if (rc == 0 && len >= 2) {
        size_t n = (size_t)(orig[1] & 0x7f);
        int minimal;

        if (orig[1] < 0x80) {
            minimal = (tlv.header_len == 2);
        } else {
            minimal = n >= 1 && n <= 4 && tlv.header_len == 2 + n && 2 + n <= len &&
                      orig[2] != 0 && (n > 1 || orig[2] >= 0x80);
        }
        __CPROVER_assert(tlv.tag == orig[0] && (orig[0] & 0x1f) != 0x1f, "spec_tag");
        __CPROVER_assert(minimal, "spec_minimal");
        __CPROVER_assert(tlv.value_len == exp_vlen, "spec_length_value");
        __CPROVER_assert(tlv.header_len <= len && tlv.value_len <= len - tlv.header_len &&
                             tlv.value == buf + tlv.header_len,
                         "spec_bounds");
    }
    return 0;
}
