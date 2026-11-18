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
 *                      source: must report an OOB access
 *
 * The -fit modes also assert that the wrapper returns the original (still
 * protected) destination pointer and that the copy really happened. Build
 * with -fno-builtin so the calls reach libc (and thus the wrappers) instead
 * of being expanded inline by the compiler.
 */
#define _GNU_SOURCE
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

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s strncat-fit|strncat-oob|wcscpy-fit|wcscpy-oob|"
			"strn-unterminated|strncpy-oob\n", argv[0]);
		return 2;
	}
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
