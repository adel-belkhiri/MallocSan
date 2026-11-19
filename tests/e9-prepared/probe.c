#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern uint64_t prepared_add(uint64_t *, uint64_t, uint64_t *);
extern void prepared_store(uint64_t *, uint64_t);

static uint64_t reference_add(uint64_t a, uint64_t b, uint64_t *flags)
{
    __asm__ volatile("add %2,%0; pushfq; pop %1"
                     : "+r"(a), "=r"(*flags) : "r"(b) : "cc");
    return a;
}

int main(int argc, char **argv)
{
    static const uint64_t values[] = {
        0, 1, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
        0xffffffffffffffffULL, 0x0f, 0x10
    };
    uint64_t *p = malloc(sizeof(*p));
    if (!p)
        return 2;
    if (argc > 1 && argv[1][0] == 'o') {
        prepared_store(p, 1); /* Activate the generated site's jump first. */
        prepared_store(p + 1, 2);
        free(p);
        return 0;
    }
    for (unsigned int repeat = 0; repeat < 100; ++repeat) {
        for (size_t a = 0; a < sizeof(values) / sizeof(values[0]); ++a) {
            for (size_t b = 0; b < sizeof(values) / sizeof(values[0]); ++b) {
                uint64_t flags, reference_flags;
                prepared_store(p, values[a]);
                uint64_t expected = reference_add(values[a], values[b], &reference_flags);
                uint64_t actual = prepared_add(p, values[b], &flags);
                if (actual != expected || ((flags ^ reference_flags) & 0x8d5)) {
                    fprintf(stderr, "arithmetic or flags mismatch\n");
                    return 1;
                }
            }
        }
    }
    puts("arithmetic and flags match");
    free(p);
    return 0;
}
