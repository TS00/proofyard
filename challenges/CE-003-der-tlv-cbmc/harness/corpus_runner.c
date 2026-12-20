/*
 * CE-003 native corpus runner. Pinned; linked against the submitted der.c and built with
 * gcc -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all.
 * Every case runs on an exact-size heap buffer so AddressSanitizer sees any read past len.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "der.h"
#include "corpus.h"

#define MAX_REPORTED 20

static uint8_t filler(size_t i)
{
    return (uint8_t)(i * 131u + 17u);
}

int main(void)
{
    size_t failed = 0;
    size_t i;

    for (i = 0; i < CORPUS_CASES; i++) {
        const corpus_case_t *c = &corpus[i];
        uint8_t *buf = NULL;
        der_tlv_t tlv;
        der_tlv_t *out = &tlv;
        size_t len = c->total_len;
        const char *why = NULL;
        int rc;

        memset(&tlv, 0xa5, sizeof tlv);
        if (c->mode == 0 || c->mode == 2) {
            size_t k;
            buf = (uint8_t *)malloc(len);
            if (buf == NULL && len != 0) {
                fprintf(stderr, "corpus: out of memory on case %zu\n", i);
                return 2;
            }
            for (k = 0; k < len; k++) {
                buf[k] = (k < c->prefix_len) ? c->prefix[k] : filler(k);
            }
        }
        if (c->mode == 2 || c->mode == 3) {
            out = NULL;
        }

        rc = der_read_tlv(buf, len, out);

        if (rc != c->rc) {
            why = "return code";
        } else if (c->mode == 0 || c->mode == 2) {
            size_t k;
            for (k = 0; k < len && why == NULL; k++) {
                if (buf[k] != ((k < c->prefix_len) ? c->prefix[k] : filler(k))) {
                    why = "input modified";
                }
            }
        }
        if (why == NULL && rc == 0) {
            if (tlv.tag != c->tag) {
                why = "tag";
            } else if (tlv.header_len != c->header_len) {
                why = "header_len";
            } else if (tlv.value_len != c->value_len) {
                why = "value_len";
            } else if (tlv.value != buf + c->header_len) {
                why = "value pointer";
            } else {
                volatile uint8_t sink = 0;
                size_t k;
                for (k = 0; k < tlv.value_len; k++) {
                    sink = (uint8_t)(sink + tlv.value[k]);
                }
                (void)sink;
            }
        }

        if (why != NULL) {
            if (failed < MAX_REPORTED) {
                fprintf(stderr, "FAIL case %zu %s: %s (rc=%d, expected %d)\n", i, c->name, why, rc, c->rc);
            }
            failed++;
        }
        free(buf);
    }

    printf("CORPUS cases=%d failed=%zu\n", CORPUS_CASES, failed);
    return failed == 0 ? 0 : 1;
}
