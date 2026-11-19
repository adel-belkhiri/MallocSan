#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

void padded_store(uint64_t *destination, uint64_t value);

#ifdef SECOND_STORE
void second_store(uint64_t *destination, uint64_t value);
#endif

int main(int argc, char **argv)
{
    uint64_t iterations = argc > 1 ? strtoull(argv[1], NULL, 10) : 20000;
    uint64_t *value = malloc(sizeof(*value));
    if (value == NULL)
        return 2;

    for (uint64_t i = 0; i < iterations; i++) {
#ifdef SECOND_STORE
        padded_store(value, i + 1);
        second_store(value, i);
#else
        padded_store(value, i);
#endif
    }

    printf("value=%llu\n", (unsigned long long)*value);
    free(value);
    return 0;
}
