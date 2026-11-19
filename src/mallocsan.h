#ifndef MALLOCSAN_H
#define MALLOCSAN_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Register one generated function outside signal handlers, after runtime init.
 * The readable executable private mapping and code must remain valid for the
 * process lifetime. MallocSan serializes libpatch access and permits patching
 * this explicit range, including anonymous mappings. Returns 0 on success.
 * The initial implementation supplies no unwind or original-PC metadata.
 */
int mallocsan_register_code(const char *name, void *address, size_t size);

#ifdef __cplusplus
}
#endif
#endif
