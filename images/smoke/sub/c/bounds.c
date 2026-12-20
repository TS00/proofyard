#include <stddef.h>
#include <stdint.h>

unsigned nondet_unsigned(void);

int main(void) {
    uint8_t a[4] = {0};
    unsigned i = nondet_unsigned();
#ifdef FIXED
    if (i < 4) a[i] = 1;
#else
    if (i < 5) a[i] = 1;
#endif
    return a[0];
}
