#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern void prepared_sse(uint64_t *, uint64_t *);
extern void prepared_sse_store(uint64_t *, uint64_t *, uint64_t *);

int main(void)
{
    static const uint64_t bits[] = {
        0, UINT64_C(0x8000000000000000), UINT64_C(0x3ff0000000000000),
        UINT64_C(0x7ff0000000000000), UINT64_C(0xfff0000000000000),
        UINT64_C(0x7ff8000000001234), UINT64_C(0x7ff0000000000001),
        UINT64_C(0xffffffffffffffff)
    };
    uint64_t *input = malloc(sizeof(*input));
    if (!input)
        return 2;
    for (unsigned repeat = 0; repeat < 100; ++repeat) {
        for (unsigned i = 0; i < sizeof(bits) / sizeof(bits[0]); ++i) {
            uint64_t output[2] = {0, UINT64_MAX};
            uint64_t source[2] = {bits[i], ~bits[i]};
            uint64_t after[2] = {0, 0};
            prepared_sse_store(input, source, after);
            if (after[0] != source[0] || after[1] != source[1])
                return 1;
            prepared_sse(input, output);
            if (output[0] != bits[i] || output[1] != 0)
                return 1;
        }
    }
    free(input);
    puts("MOVSD values and upper lane match");
    return 0;
}
