/* Test helper. Dump libpatch state after MallocSan has stopped its worker. */
#include <libpatch/patch.h>
#include <stdlib.h>

__attribute__((destructor(101)))
static void dump_patch_state(void)
{
    const char *path = getenv("DW_LIBPATCH_DUMP");
    if (path)
        (void)patch_dump_to_file(PATCH_DUMP_DWARF | PATCH_DUMP_PATCH,
                                path, PATCH_DUMP_FMT_TEXT);
}
