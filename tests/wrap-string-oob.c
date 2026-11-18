/*
 * Regression test for the semantic strncat()/wcscpy() wrappers (which also
 * exercises strnlen() and wcslen()).
 *
 * glibc's optimized implementations of these functions use SIMD accesses that
 * may touch aligned 32/128-byte blocks slightly before or after the logical
 * string range. Without semantic wrappers, MallocSan checks those internal
 * machine accesses against the exact allocation bounds and reports false
 * out-of-bounds errors on correctly sized buffers. The wrappers instead check
 * the API-level range and run the real libc function on untainted pointers.
 *
 * Modes (argv[1]):
 *   strncat-fit        exact-fit strncat: must NOT report, exits 0
 *   strncat-oob        dest one byte too small: must report an OOB access
 *   wcscpy-fit         exact-fit wcscpy: must NOT report, exits 0
 *   wcscpy-oob         dest one wchar_t too small: must report an OOB access
 *   strn-unterminated  strncmp, strncasecmp, strncpy, __strncpy_chk and
 *                      __strncat_chk on a source with no NUL within n bytes,
 *                      ending right before a PROT_NONE page: must NOT
 *                      report or fault, exits 0
 *   strncpy-oob        strncpy reading past an unterminated protected
 *                      source: must report the first byte past the object
 *
 * Protected strings are scanned within their object (dw_checked_strnlen):
 *   string-fit         string routines on exactly terminated protected
 *                      strings: must NOT report, exits 0
 *   compare-mismatch   strcmp-family calls on unterminated protected buffers
 *                      that differ before their end: must NOT report
 *   zero-length        n = 0 calls on a pointer to the end of an object:
 *                      must NOT report
 *   strlen-oob         strlen of an object with no NUL: must report the first
 *                      byte past the object
 *   end-pointer        strlen of a pointer to the end of an object: same
 *   past-end           strlen of a pointer beyond its object: must report
 *   strncmp-oob        strncmp equal up to the end of an unterminated object
 *                      and allowed to go on: must report the next byte
 *   use-after-free     strlen of a freed (unmapped) object: must report the
 *                      stale pointer instead of faulting
 *   guard-page         strlen of an object with no NUL, followed by non-zero
 *                      allocator padding and an inaccessible page: must
 *                      report before the scan can reach the page
 *                      (exits 77 when the layout cannot be arranged)
 *
 * The -fit modes also assert that the wrapper returns the original (still
 * protected) destination pointer and that the copy really happened. Build
 * with -fno-builtin so the calls reach libc (and thus the wrappers) instead
 * of being expanded inline by the compiler.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wchar.h>

/* Called directly so the test does not depend on _FORTIFY_SOURCE. */
extern char *__strncpy_chk(char *dest, const char *src, size_t n, size_t destlen);
extern char *__strncat_chk(char *dest, const char *src, size_t n, size_t destlen);

/* Clears the object-id tag of a protected pointer (DW_ADDR_MASK, src/dw-protect.h). */
#define ADDR_MASK ((uintptr_t)0x00007fffffffffffULL)

static volatile size_t sink;

static int test_strncat(int oob)
{
	size_t alloc = oob ? 99 : 100;	/* logical need: 99 chars + NUL */
	char *dest = malloc(alloc);
	char source[100];

	if (dest == NULL)
		return 2;

	memset(source, 'A', 99);
	source[99] = '\0';

	dest[0] = '\0';
	char *ret = strncat(dest, source, 100);

	if (ret != dest) {
		fprintf(stderr, "strncat returned %p, expected protected dest %p\n",
			(void *)ret, (void *)dest);
		return 3;
	}
	if (dest[0] != 'A' || dest[98] != 'A' || dest[99] != '\0')
		return 4;
	if (strnlen(dest, 100) != 99)
		return 5;

	free(dest);
	return 0;
}

static int test_wcscpy(int oob)
{
	size_t chars = 50;		/* logical need: 49 characters + NUL */
	wchar_t *dest = malloc((oob ? chars - 1 : chars) * sizeof(wchar_t));
	wchar_t source[50];

	if (dest == NULL)
		return 2;

	for (size_t i = 0; i < chars - 1; i++)
		source[i] = L'B';
	source[chars - 1] = L'\0';

	wchar_t *ret = wcscpy(dest, source);

	if (ret != dest) {
		fprintf(stderr, "wcscpy returned %p, expected protected dest %p\n",
			(void *)ret, (void *)dest);
		return 3;
	}
	if (dest[0] != L'B' || dest[48] != L'B' || dest[49] != L'\0')
		return 4;
	if (wcslen(dest) != chars - 1)
		return 5;

	free(dest);
	return 0;
}

/*
 * A routine limited to n bytes accepts a source with no NUL within those n
 * bytes, e.g. a field in an mmap'd file. The source here ends right before a
 * PROT_NONE page, so a wrapper that scans past n bytes to size its bounds
 * check faults where libc itself does not.
 */
static int test_strn_unterminated(void)
{
	long page = sysconf(_SC_PAGESIZE);
	char *map = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (map == MAP_FAILED || mprotect(map + page, page, PROT_NONE) != 0)
		return 2;

	char *src = map + page - 4;	/* "ABCD", no NUL, then the guard page */
	char *dest = malloc(16);

	if (dest == NULL)
		return 2;
	memcpy(src, "ABCD", 4);

	if (strncmp(src, "ABCD", 4) != 0)
		return 3;
	if (strncasecmp(src, "abcd", 4) != 0)
		return 4;

	memset(dest, 0, 16);
	strncpy(dest, src, 4);
	if (memcmp(dest, "ABCD", 5) != 0)
		return 5;

	memset(dest, 0, 16);
	__strncpy_chk(dest, src, 4, 16);
	if (memcmp(dest, "ABCD", 5) != 0)
		return 6;

	memset(dest, 0, 16);
	dest[0] = 'x';
	__strncat_chk(dest, src, 4, 16);
	if (memcmp(dest, "xABCD", 6) != 0)
		return 7;

	free(dest);
	munmap(map, 2 * page);
	return 0;
}

/* Bounding the scan by n must not hide a source read past the object. */
static int test_strncpy_oob(void)
{
	char *src = malloc(4);		/* "WXYZ" without NUL: byte 4 is read */
	char dest[8];

	if (src == NULL)
		return 2;
	memcpy(src, "WXYZ", 4);
	strncpy(dest, src, sizeof(dest));
	free(src);
	return 0;
}

/* Exactly terminated protected strings, nothing to spare: no report. */
static int test_string_fit(void)
{
	char *p = malloc(5);		/* "ABCD" + NUL */
	char *d = malloc(5);
	char *cat = malloc(9);		/* "AB" + "CDEFGH" + NUL */

	if (p == NULL || d == NULL || cat == NULL)
		return 2;
	memcpy(p, "ABCD", 5);

	if (strlen(p) != 4 || strnlen(p, 100) != 4)
		return 3;
	if (strchr(p, 'D') != p + 3 || strrchr(p, 'A') != p)
		return 4;
	if (strcmp(p, "ABCD") != 0 || strcasecmp(p, "abcd") != 0)
		return 5;
	/* Equal through the NUL of p, then n goes on past the object. */
	if (strncmp(p, "ABCDxxxx", 100) >= 0 || strncasecmp(p, "abcd", 100) != 0)
		return 6;
	if (strspn(p, "AB") != 2 || strcspn(p, "D") != 3 || strstr(p, "CD") != p + 2)
		return 7;
	if (strcpy(d, p) != d || strcmp(d, p) != 0)
		return 8;
	memcpy(cat, "AB", 3);
	if (strcat(cat, "CDEFGH") != cat || strcmp(cat, "ABCDEFGH") != 0)
		return 9;

	free(cat);
	free(d);
	free(p);
	return 0;
}

/*
 * Unterminated protected buffers compared where they differ: the comparison
 * stops at the first difference, inside both objects, so nothing is read out
 * of bounds even when n is larger than the objects.
 */
static int test_compare_mismatch(void)
{
	char *p = malloc(4), *q = malloc(4);

	if (p == NULL || q == NULL)
		return 2;
	memcpy(p, "ABCD", 4);
	memcpy(q, "ABCE", 4);

	if (strncmp(p, "XYZW_0123456789", 16) >= 0)
		return 3;
	if (strncasecmp(p, "xyzw_0123456789", 16) >= 0)
		return 4;
	if (strcmp(p, "XYZ") >= 0 || strcasecmp(p, "xyz") >= 0)
		return 5;
	if (strcmp(p, q) >= 0)		/* differ at the last byte of both */
		return 6;

	free(q);
	free(p);
	return 0;
}

/* Zero-length calls read nothing, even at the very end of an object. */
static int test_zero_length(void)
{
	char *p = malloc(4), *d = malloc(4);

	if (p == NULL || d == NULL)
		return 2;
	memcpy(p, "ABCD", 4);
	char *end = p + 4;

	if (strncmp(end, "x", 0) != 0 || strncasecmp(end, "x", 0) != 0)
		return 3;
	if (strnlen(end, 0) != 0)
		return 4;
	d[0] = '\0';
	strncpy(d, end, 0);
	strncat(d, end, 0);
	if (d[0] != '\0')
		return 5;

	free(d);
	free(p);
	return 0;
}

static int test_strlen_oob(void)
{
	char *p = malloc(8);

	if (p == NULL)
		return 2;
	memset(p, 'A', 8);		/* no NUL */
	sink = strlen(p);
	return 0;
}

static int test_end_pointer(void)
{
	char *p = malloc(4);

	if (p == NULL)
		return 2;
	memcpy(p, "ABCD", 4);
	sink = strlen(p + 4);
	return 0;
}

static int test_past_end(void)
{
	char *p = malloc(4);

	if (p == NULL)
		return 2;
	memcpy(p, "ABC", 4);
	sink = strlen(p + 64);
	return 0;
}

static int test_strncmp_oob(void)
{
	char *p = malloc(4);

	if (p == NULL)
		return 2;
	memcpy(p, "ABCD", 4);		/* no NUL; equal to the other string so far */
	sink = (size_t)strncmp(p, "ABCDEFGH", 8);
	return 0;
}

/* Large enough for glibc to mmap the chunk, so free() unmaps it. */
#define MMAP_CHUNK_PAGES 33
#define PAGE_4K 4096UL

static int test_use_after_free(void)
{
	char *p = malloc(MMAP_CHUNK_PAGES * PAGE_4K);
	char *volatile stale = p;	/* keep the compiler out of the way */

	if (p == NULL)
		return 2;
	strcpy(p, "freed");
	free(p);
	sink = strlen(stale);
	return 0;
}

/*
 * An object whose glibc mapping ends right at a PROT_NONE page. A request of
 * k pages - 24 bytes makes glibc mmap exactly k pages: a 16-byte chunk header,
 * the object, then 8 bytes of padding. The padding is made non-zero through
 * the untagged alias, so an unbounded scan of the unterminated object runs
 * into the inaccessible page.
 */
static int test_guard_page(void)
{
	size_t size = MMAP_CHUNK_PAGES * PAGE_4K - 24;

	if (sysconf(_SC_PAGESIZE) != (long)PAGE_4K)
		return 77;

	/*
	 * Reserve one more page than the chunk, release all but the top page to
	 * leave an exact-size hole below it, and let glibc mmap the chunk. Top-down
	 * placement may pick a higher hole first: such attempts are kept, so they
	 * fill those holes, and the next attempt tries again.
	 */
	for (int attempt = 0; attempt < 64; attempt++) {
		size_t span = (MMAP_CHUNK_PAGES + 1) * PAGE_4K;
		char *hole = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (hole == MAP_FAILED)
			return 2;
		munmap(hole, MMAP_CHUNK_PAGES * PAGE_4K);

		char *p = malloc(size);
		if (p == NULL)
			return 2;
		char *raw = (char *)((uintptr_t)p & ADDR_MASK);
		if (raw - 16 != hole)
			continue;

		memset(p, 'A', size);			/* no NUL in the object */
		memset(raw + size, 'S', 8);		/* nor in the padding */
		sink = strlen(p);
		return 0;
	}
	return 77;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <mode> (see the header comment)\n", argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "string-fit") == 0)
		return test_string_fit();
	if (strcmp(argv[1], "compare-mismatch") == 0)
		return test_compare_mismatch();
	if (strcmp(argv[1], "zero-length") == 0)
		return test_zero_length();
	if (strcmp(argv[1], "strlen-oob") == 0)
		return test_strlen_oob();
	if (strcmp(argv[1], "end-pointer") == 0)
		return test_end_pointer();
	if (strcmp(argv[1], "past-end") == 0)
		return test_past_end();
	if (strcmp(argv[1], "strncmp-oob") == 0)
		return test_strncmp_oob();
	if (strcmp(argv[1], "use-after-free") == 0)
		return test_use_after_free();
	if (strcmp(argv[1], "guard-page") == 0)
		return test_guard_page();
	if (strcmp(argv[1], "strn-unterminated") == 0)
		return test_strn_unterminated();
	if (strcmp(argv[1], "strncpy-oob") == 0)
		return test_strncpy_oob();
	if (strcmp(argv[1], "strncat-fit") == 0)
		return test_strncat(0);
	if (strcmp(argv[1], "strncat-oob") == 0)
		return test_strncat(1);
	if (strcmp(argv[1], "wcscpy-fit") == 0)
		return test_wcscpy(0);
	if (strcmp(argv[1], "wcscpy-oob") == 0)
		return test_wcscpy(1);
	fprintf(stderr, "unknown mode %s\n", argv[1]);
	return 2;
}
