#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "../../src/mallocsan.h"

int main(void)
{
    const unsigned char bytes[] = {0x48, 0x89, 0xb7, 0, 0, 0, 0, 0xc3};
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    void *code = mmap(NULL, page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int (*register_code)(const char *, void *, size_t) =
        dlsym(RTLD_DEFAULT, "mallocsan_register_code");
    if (code == MAP_FAILED || !register_code)
        return 2;
    memcpy(code, bytes, sizeof(bytes));
    if (mprotect(code, page, PROT_READ | PROT_EXEC) ||
        register_code("generated_store", code, sizeof(bytes)) ||
        register_code("generated_store", code, sizeof(bytes)))
        return 3;
    uint64_t *value = malloc(sizeof(*value));
    if (!value)
        return 4;
    void (*store)(uint64_t *, uint64_t) = code;
    for (uint64_t i = 0; i < 20000; ++i)
        store(value, i);
    printf("value=%llu\n", (unsigned long long)*value);
    free(value);
    /* Keep code mapped through runtime shutdown while patches are installed. */
    return 0;
}
