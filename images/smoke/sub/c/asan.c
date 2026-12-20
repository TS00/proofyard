#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    (void)argv;
    int *p = malloc(4 * sizeof *p);
    if (!p) return 2;
    for (int i = 0; i < 4; i++) p[i] = i;
    int idx = argc + 2; /* argc == 1 -> 3 (in bounds); argc == 2 -> 4 (heap overflow) */
    printf("%d\n", p[idx]);
    free(p);
    return 0;
}
