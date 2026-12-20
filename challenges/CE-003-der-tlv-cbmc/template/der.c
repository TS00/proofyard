#include <stddef.h>
#include <stdint.h>
#include "der.h"

int der_read_tlv(const uint8_t *buf, size_t len, der_tlv_t *out)
{
    uint32_t hdr;
    uint32_t vlen;
    uint32_t end;
    size_t n;
    size_t i;
    uint8_t b;

    if (buf == NULL || out == NULL || len < 2) {
        return -1;
    }
    if ((buf[0] & 0x1fu) == 0x1fu) {
        return -1;
    }

    b = buf[1];
    if (b < 0x80u) {
        hdr = 2;
        vlen = b;
    } else {
        n = (size_t)(b & 0x7fu);
        if (n > 4) {
            return -1;
        }
        vlen = 0;
        for (i = 0; i < n; i++) {
            vlen = (vlen << 8) | buf[2 + i];
        }
        hdr = (uint32_t)(2 + n);
        if (hdr > len) {
            return -1;
        }
    }

    end = hdr + vlen;
    if (end > len) {
        return -1;
    }

    out->tag = buf[0];
    out->header_len = hdr;
    out->value_len = vlen;
    out->value = buf + hdr;
    return 0;
}
