#ifndef DW_PROTECT_H
#define DW_PROTECT_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"

/*
 * There are different ways to protect heap objects.
 *
 * One is pointer tainting, dereferencing the pointer will trigger a SIGSEGV
 * giving control to check the access.
 *
 * Another is mprotect, protecting the object storage, triggering a SIGSEGV
 * when the mprotected memory is accessed.
 *
 * This header can accomodate only the first model.
 */


/*
 * We are within the MallocSan internals, do not protect heap objects
 * This variable should be thread local storage for multi-threading
 */
extern __thread bool dw_protect_active __attribute__((tls_model("initial-exec")));

/* Initialize the module */
void dw_protect_init();

/* Check that the pointer to the object is within bounds */
DW_INTERNAL bool dw_check_access(const void *ptr, size_t size);

/*
 * Same bounds check, but used on the patch-probe (handler) path. On a
 * violation it makes the supplied probe context available to the APP backtrace
 * so the report unwinds the application stack rather than libpatch internals.
 * The seed is set only on the (rare) out-of-bounds path, so the in-bounds
 * steady-state access pays no thread-local store. A NULL ctx behaves exactly
 * like dw_check_access().
 */
struct patch_exec_context;
DW_INTERNAL bool dw_check_access_ctx(const void *ptr, size_t size,
						 const struct patch_exec_context *ctx);

/*
 * Silent in-bounds predicate (no report, no cache side effects) used by the
 * SIGSEGV emulate-and-skip fast path to decide whether an access is safe to
 * perform inline. False means fall back to the single-step path.
 */
DW_INTERNAL bool dw_access_in_bounds(const void *ptr, size_t size);

/*
 * Bound for a read through ptr whose length is not known in advance (string
 * scans in the libc wrappers). For a protected pointer into a live object,
 * store in *avail the number of bytes from ptr to the end of the object and
 * return true; ptr may point exactly at the end (*avail = 0).
 *
 * Return false, leaving *avail unchanged, when there is no bound to enforce:
 * ptr is unprotected, or it lies outside its object, which has then just been
 * reported like any out-of-bounds access. A protected pointer whose object is
 * freed (or whose tag names no object) is reported as a fatal error, since the
 * memory behind it may already be unmapped.
 */
DW_INTERNAL bool dw_object_avail(const void *ptr, size_t *avail);

/* Get the allocated size of a protected object */
size_t dw_get_size(void *ptr);

/* Get the base address of a protected object */
void* dw_get_base_addr(void *ptr);

/*
 * Layout of a tainted pointer.
 *
 * The object ID (taint tag) is stored in bits 47 through 62, giving 16 tag bits:
 * tag 0 means "no taint" and tags 1 to 65535 identify protected objects.
 *
 * Bit 47 is available because, with 4-level paging, user-space addresses are
 * below 2^47: bits 47 to 63 of a valid user pointer are all zero. Setting any
 * tag bit makes bits 47 to 63 no longer all equal, so the address is
 * noncanonical and dereferencing it faults. An allocation whose address does
 * not fit below 2^47 (possible only with 5-level paging and an explicit high
 * mmap hint) is left untainted, see dw_protect().
 *
 * Bit 63 is never part of the tag. A value with bit 63 set is treated as not
 * tainted, which keeps negative integers (indices, displacements, error
 * sentinels such as (void *)-1) and the scale-2 compound-taint residue from
 * being mistaken for tainted pointers.
 */
#define DW_TAG_SHIFT 47
#define DW_TAG_BITS  16
#define DW_TAG_MASK  ((uintptr_t)0x7fff800000000000ULL)
#define DW_ADDR_MASK ((uintptr_t)0x00007fffffffffffULL)
#define DW_MSB_MASK  ((uintptr_t)1 << 63)

/* Largest object ID that fits in the tag. */
#define DW_OID_MAX   ((1u << DW_TAG_BITS) - 1)

/*
 * Extract the object ID from a pointer value. The caller must have ruled out
 * bit 63 (see dw_is_protected) when the value may not be a pointer.
 */
static inline unsigned dw_ptr_oid(uintptr_t p)
{
	return (unsigned)((p & DW_TAG_MASK) >> DW_TAG_SHIFT);
}

/*
 * Check if the object is protected (the pointer carries a taint tag).
 *
 * Defined inline in the header because this is on the steady-state patched
 * access path and is called several times per protected access; an out-of-line
 * definition in the OID backend would otherwise be reached through the PLT.
 */
static inline bool dw_is_protected(const void *ptr)
{
	uintptr_t p = (uintptr_t)ptr;

	/* No taint when the MSB is set or when the tag field is zero
	 * (this also covers the null pointer). */
	if (unlikely(p & DW_MSB_MASK))
		return false;
	return (p & DW_TAG_MASK) != 0;
}

/* Return the untainted pointer (inlined for the same reason as above). */
static inline void *dw_unprotect(const void *ptr)
{
	if (!dw_is_protected(ptr))
		return (void *)ptr;
	return (void *)((uintptr_t)ptr & DW_ADDR_MASK);
}

/*
 * Reapply the taint from the old pointer to ptr. Sometimes a function returns
 * an updated pointer to a buffer (e.g., advancing the current position while
 * you parse the content).
 */
DW_INTERNAL void* dw_reprotect(const void *ptr, const void *old_ptr);

/* Alloc a protected object */
void* dw_malloc_protect(size_t size, void* caller);

/* Memalign a protected object */
void* dw_memalign_protect(size_t alignment, size_t size, void* caller);

/* Free a protected object */
void dw_free_protect(void *ptr);

extern void *__libc_malloc(size_t size);
extern void __libc_free(void *ptr);
extern void *__libc_calloc(size_t nmemb, size_t size);
extern void *__libc_realloc(void *ptr, size_t size);
extern void *__libc_memalign(size_t alignment, size_t size);

#endif /* DW_LOG_H */
