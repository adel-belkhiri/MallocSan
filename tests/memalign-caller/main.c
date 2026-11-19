#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>

extern void *library_memalign(size_t size);

int main(void)
{
    unsigned char *library = library_memalign(32);
    unsigned char *application = memalign(64, 32);
    if (!library || !application)
        return 2;
    application[0] = 7;
    if (library[0] != 9 || application[0] != 7)
        return 1;
    free(library);
    free(application);
    puts("memalign callers checked");
    return 0;
}
