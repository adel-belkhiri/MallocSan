#include <malloc.h>
#include <stddef.h>

void *library_memalign(size_t size)
{
    unsigned char *p = memalign(64, size);
    if (p)
        p[0] = 9;
    return p;
}
