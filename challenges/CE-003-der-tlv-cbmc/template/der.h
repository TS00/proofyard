#ifndef DER_H
#define DER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    size_t header_len;
    size_t value_len;
    const uint8_t *value;
} der_tlv_t;

/*
 * Parse the first DER TLV header of buf[0..len) and describe its value.
 *
 * Returns 0 on success and fills every field of *out:
 *   tag        = buf[0]
 *   header_len = 2 for the short form, 2 + n for a long form with n length octets (1..4)
 *   value_len  = the decoded length
 *   value      = buf + header_len
 * with header_len + value_len <= len. Bytes after the value are ignored.
 *
 * Returns -1 and leaves *out unspecified when:
 *   - buf == NULL, out == NULL or len < 2
 *   - the tag uses the high-tag-number form (buf[0] & 0x1f) == 0x1f
 *   - the length is indefinite (0x80), reserved (0xff) or needs more than 4 octets
 *   - the length is not the minimal DER encoding
 *     (0x81 followed by a value below 0x80, or a long form whose first length octet is 0x00)
 *   - the length octets or the value do not fit in len
 */
int der_read_tlv(const uint8_t *buf, size_t len, der_tlv_t *out);

#endif
