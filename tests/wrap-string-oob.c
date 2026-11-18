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
 * Collation, matching, search and stpcpy wrappers (glibc otherwise runs its
 * vector string code on the caller's pointers from inside these):
 *   more-fit           strcoll, strcoll_l, __strcoll_l, fnmatch, strchrnul,
 *                      strpbrk, strcasestr, index, rindex, memrchr, rawmemchr,
 *                      stpcpy, stpncpy, __stpcpy_chk and __stpncpy_chk on
 *                      exactly sized protected strings: must NOT report,
 *                      results match, returned pointers keep the taint
 *   more-untagged      the same calls on unprotected strings: same results
 *   strcoll-oob        strcoll of an object with no NUL: must report the
 *                      first byte past it
 *   fnmatch-oob        fnmatch of an object with no NUL: same
 *   rawmemchr-oob      rawmemchr for a byte missing from the object: same
 *   memrchr-oob        memrchr with n one byte past the object: same
 *   stpcpy-oob         stpcpy into a destination one byte too small: same
 *   stpcpy-chk         __stpcpy_chk past destlen: glibc must still abort
 *   stpncpy-chk        __stpncpy_chk with n past destlen: same
 *
 * Duplication wrappers (the copy is allocated like the caller's malloc):
 *   dup-fit            strdup and strndup of exactly sized protected
 *                      strings, including an unterminated source that
 *                      strndup is limited to: must NOT report; each copy is
 *                      a distinct protected object with the right contents
 *   dup-untagged       the same from unprotected strings: copies are
 *                      protected
 *   strdup-oob         strdup of an object with no NUL: must report the
 *                      first byte past it
 *   strndup-oob        strndup past the end of an unterminated object: same
 *   dup-copy-oob       a write one byte past a strdup copy: must report it,
 *                      with the caller of strdup as allocation site
 *
 * The -fit modes also assert that the wrapper returns the original (still
 * protected) destination pointer and that the copy really happened. Build
 * with -fno-builtin so the calls reach libc (and thus the wrappers) instead
 * of being expanded inline by the compiler.
 */
#define _GNU_SOURCE
#include <fnmatch.h>
#include <locale.h>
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
extern char *__stpcpy_chk(char *dest, const char *src, size_t destlen);
extern char *__stpncpy_chk(char *dest, const char *src, size_t n, size_t destlen);
extern int __strcoll_l(const char *s1, const char *s2, locale_t loc);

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

static int sign(int v)
{
	return (v > 0) - (v < 0);
}

/*
 * s holds "abc", dot ".", dotdot ".." and d has room for 4 bytes, each with
 * nothing to spare when they are protected. Returned pointers are compared
 * with pointers derived from the arguments, so a lost or wrong taint fails.
 * "." against ".." is the comparison where ls failed: collation finds them
 * equal and glibc breaks the tie with its internal strcmp.
 */
static int run_more(char *s, char *dot, char *dotdot, char *d)
{
	locale_t c_loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);

	if (c_loc == (locale_t)0)
		return 2;
	if (sign(strcoll(dot, dotdot)) != sign(strcoll(".", "..")))
		return 10;
	if (sign(strcoll_l(dot, dotdot, c_loc)) >= 0 || sign(__strcoll_l(s, dot, c_loc)) <= 0)
		return 11;
	if (fnmatch("a*", s, 0) != 0 || fnmatch(s, "abc", 0) != 0 ||
	    fnmatch("x*", s, 0) != FNM_NOMATCH)
		return 12;
	if (strchrnul(s, 'c') != s + 2 || strchrnul(s, 'z') != s + 3)
		return 13;
	if (strpbrk(s, "cb") != s + 1 || strpbrk(s, "xyz") != NULL)
		return 14;
	if (strcasestr(s, "BC") != s + 1 || strcasestr(s, "x") != NULL)
		return 15;
	if (index(s, 'b') != s + 1 || rindex(s, 'a') != s)
		return 16;
	if (memrchr(s, 'a', 3) != s || memrchr(s + 4, 'a', 0) != NULL)
		return 17;
	if (rawmemchr(s, 'c') != s + 2 || rawmemchr(s, '\0') != s + 3)
		return 18;
	if (stpcpy(d, s) != d + 3 || strcmp(d, "abc") != 0)
		return 19;
	memset(d, 'x', 4);
	if (stpncpy(d, s, 4) != d + 3 || memcmp(d, "abc", 4) != 0)
		return 20;
	memset(d, 'x', 4);
	if (__stpcpy_chk(d, s, 4) != d + 3 || strcmp(d, "abc") != 0)
		return 21;
	memset(d, 'x', 4);
	if (__stpncpy_chk(d, s, 4, 4) != d + 3 || memcmp(d, "abc", 4) != 0)
		return 22;

	freelocale(c_loc);
	return 0;
}

static int test_more(int tagged)
{
	setlocale(LC_ALL, "");
	if (!tagged) {
		char s[] = "abc", dot[] = ".", dotdot[] = "..", d[4];
		return run_more(s, dot, dotdot, d);
	}

	char *s = malloc(4), *dot = malloc(2), *dotdot = malloc(3), *d = malloc(4);
	if (s == NULL || dot == NULL || dotdot == NULL || d == NULL)
		return 2;
	memcpy(s, "abc", 4);
	memcpy(dot, ".", 2);
	memcpy(dotdot, "..", 3);
	return run_more(s, dot, dotdot, d);
}

/* A protected 4-byte object holding "ABCD" with no NUL. */
static char *unterminated4(void)
{
	char *p = malloc(4);

	if (p != NULL)
		memcpy(p, "ABCD", 4);
	return p;
}

static int test_more_oob(const char *mode)
{
	char *p = unterminated4();

	if (p == NULL)
		return 2;
	if (strcmp(mode, "strcoll-oob") == 0)
		sink = (size_t)strcoll(p, "ABCDE");
	else if (strcmp(mode, "fnmatch-oob") == 0)
		sink = (size_t)fnmatch("*", p, 0);
	else if (strcmp(mode, "rawmemchr-oob") == 0)
		sink = (size_t)rawmemchr(p, '\0');
	else if (strcmp(mode, "memrchr-oob") == 0) {
		volatile size_t n = 5;	/* one past the object, hidden from the compiler */
		sink = (size_t)memrchr(p, 'A', n);
	} else if (strcmp(mode, "stpcpy-oob") == 0) {
		char *d = malloc(3);		/* "abc" needs 4 */
		if (d == NULL)
			return 2;
		sink = (size_t)stpcpy(d, "abc");
	} else {
		char d[4];			/* unprotected: only glibc checks */
		if (strcmp(mode, "stpcpy-chk") == 0)
			sink = (size_t)__stpcpy_chk(d, "abcdef", sizeof(d));
		else
			sink = (size_t)__stpncpy_chk(d, "abcdef", 6, sizeof(d));
	}
	return 0;
}

static uintptr_t tag_of(const void *p)
{
	return (uintptr_t)p & ~ADDR_MASK;
}

/* A protected copy with the expected contents, distinct from its source. */
static int check_copy(const char *copy, const char *src, const char *expect)
{
	if (copy == NULL)
		return 2;
	if (tag_of(copy) == 0 || tag_of(copy) == tag_of(src))
		return 3;
	if (strcmp(copy, expect) != 0)
		return 4;
	free((void *)copy);
	return 0;
}

static int test_dup(int tagged)
{
	char stack_s[] = "abc";
	char *s = stack_s;
	char *p = unterminated4();
	int rc;

	if (p == NULL)
		return 2;
	if (tagged) {
		s = malloc(4);
		if (s == NULL)
			return 2;
		memcpy(s, "abc", 4);
	}

	if ((rc = check_copy(strdup(s), s, "abc")) != 0)
		return 10 + rc;
	if ((rc = check_copy(strndup(s, 2), s, "ab")) != 0)
		return 20 + rc;
	if ((rc = check_copy(strndup(s, 100), s, "abc")) != 0)
		return 30 + rc;
	if ((rc = check_copy(strndup(s, 0), s, "")) != 0)
		return 40 + rc;
	/* strndup reads at most n bytes: an unterminated 4-byte source is fine. */
	if ((rc = check_copy(strndup(p, 4), p, "ABCD")) != 0)
		return 50 + rc;
	return 0;
}

/* Not inlined, so that the report names it as the allocation site. */
__attribute__((noinline)) char *dup_copy_overflow(void)
{
	char *copy = strdup("abc");		/* 4 bytes */
	volatile size_t past = 4;

	if (copy != NULL)
		copy[past] = 'x';
	return copy;
}

static int test_dup_oob(const char *mode)
{
	char *p = unterminated4();

	if (p == NULL)
		return 2;
	if (strcmp(mode, "strdup-oob") == 0)
		sink = (size_t)strdup(p);
	else if (strcmp(mode, "strndup-oob") == 0)
		sink = (size_t)strndup(p, 8);
	else
		sink = (size_t)dup_copy_overflow();
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <mode> (see the header comment)\n", argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "dup-fit") == 0)
		return test_dup(1);
	if (strcmp(argv[1], "dup-untagged") == 0)
		return test_dup(0);
	if (strcmp(argv[1], "strdup-oob") == 0 || strcmp(argv[1], "strndup-oob") == 0 ||
	    strcmp(argv[1], "dup-copy-oob") == 0)
		return test_dup_oob(argv[1]);
	if (strcmp(argv[1], "more-fit") == 0)
		return test_more(1);
	if (strcmp(argv[1], "more-untagged") == 0)
		return test_more(0);
	if (strstr(argv[1], "-oob") != NULL || strcmp(argv[1], "stpcpy-chk") == 0 ||
	    strcmp(argv[1], "stpncpy-chk") == 0) {
		const char *more[] = { "strcoll-oob", "fnmatch-oob", "rawmemchr-oob",
				       "memrchr-oob", "stpcpy-oob", "stpcpy-chk", "stpncpy-chk" };
		for (size_t i = 0; i < sizeof(more) / sizeof(more[0]); i++)
			if (strcmp(argv[1], more[i]) == 0)
				return test_more_oob(argv[1]);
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
