#define _GNU_SOURCE

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <libintl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <locale.h>
#include <malloc.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/user.h>
#include <sys/stat.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>
#include <time.h>

#include <libpatch/tools.h>

#include "dw-log.h"
#include "dw-patch.h"
#include "dw-printf.h"
#include "dw-protect.h"
#include "dw-wrap-glibc.h"

extern void signal_protected(int sig, siginfo_t *info, void *context);

/*
 * We wrap all important calls to glibc to insure that pointers are checked and
 * unprotected before being used internally in glibc or passed to system calls.
 *
 * For each pointer argument, we need to check, unprotect, call the glibc
 * function and reprotect. If a glibc function calls another nested glibc
 * function, there is no need to do further processing, because the arguments
 * should have already been checked and unprotected.

 * Intercepting common glibc functions to check access and remove the protection
 * from pointers is essential for system calls because otherwise they will fail.
 * It is also useful for utility functions, as it can simplify the access check
 * (a single one instead of multiple ones) and avoid some functions that may
 * perform tricky pointer arithmetic (e.g. memcpy / memmove).
 *
 * Only a minimal set of wrappers was implemented, it is far from being
 * complete. Moreover, some of the wrappers are incomplete. For instance, for
 * the execvpe and similar functions, the argv and envp arrays are unprotected,
 * but not the pointers contained within. This would require allocating a new
 * array where to copy the unprotected pointers.
 */

/*
 * Check that we can get the desired symbol.
 */
void *dlsym_check(void *restrict handle, const char *restrict symbol)
{
	void *ret = dlsym(handle, symbol);
	if (ret == NULL)
		DW_LOG(WARNING, WRAP, "Symbol %s not found\n", symbol);

	return ret;
}

/*
 * Size of argv arguments in execve and similar functions.
 */
static size_t arglen(char *const argv[])
{
	size_t i = 0;
	for (; argv[i] != NULL; i++)
		;
	return sizeof(char *) * (i + 1);
}

/*
 * Deep-unprotect an argv/envp vector for exec*().
 *
 * These vectors go straight to the kernel, which cannot dereference a tainted
 * pointer: a non-canonical address is simply rejected with EFAULT. Unprotecting
 * the vector pointer is not sufficient -- every *element* is itself a pointer
 * into (typically) the heap and may carry its own taint, so exec fails with
 * "Bad address" even though the vector itself is clean. Build a clean
 * NULL-terminated copy with each element unprotected.
 *
 * `argv` must already be the unprotected vector pointer so the walk is valid.
 * On success exec replaces the image and the copy goes with it; the caller frees
 * it on failure via *owned. If the allocation fails we hand back the original
 * vector, which is exactly the previous behaviour.
 */
static char *const *dw_unprotect_argv(char *const argv[], char ***owned)
{
	*owned = NULL;
	if (argv == NULL)
		return NULL;

	size_t n = 0;
	while (argv[n] != NULL)
		n++;

	char **copy = malloc((n + 1) * sizeof(char *));
	if (copy == NULL)
		return argv;

	for (size_t i = 0; i < n; i++)
		copy[i] = (char *) dw_unprotect((void *) argv[i]);
	copy[n] = NULL;

	*owned = copy;
	return (char *const *) copy;
}

/*
 * Have our own strlen, not called with tainted pointers, that will
 * not be instrumented by libpatch.
 */
size_t dw_strlen(const char *s)
{
	const char *cursor;
	for (cursor = s; *cursor != 0; cursor++)
		;
	return (size_t) (cursor - s);
}

/* Declare all the pointers to the original libc functions */
static char* (*libc_strchr)(const char *s, int c);
static char* (*libc_strrchr)(const char *s, int c);
static int (*libc_strcmp)(const char *s1, const char *s2);
static int (*libc_strcasecmp)(const char *s1, const char *s2);
static int (*libc_strncmp)(const char *s1, const char *s2, size_t n);
static int (*libc_strncasecmp)(const char *s1, const char *s2, size_t n);
static int (*libc_fputs)(const char *restrict s, FILE *restrict stream);
static int (*libc_puts)(const char *s);
static size_t (*libc_strlen)(const char *s);
static int (*libc_open)(const char *pathname, int flags, ...);
static int (*libc_open64)(const char *pathname, int flags, ...);
static int (*libc_openat)(int dirfd, const char *pathname, int flags, ...);
static int (*libc_creat)(const char *pathname, mode_t mode);
static int (*libc_access)(const char *pathname, int mode);
static int (*libc_mkdir)(const char *pathname, mode_t mode);
static int (*libc_rmdir)(const char *pathname);
static int (*libc_rename)(const char *oldpath, const char *newpath);
static char* (*libc_getcwd)(char *buf, size_t size);
static int (*libc_unlink)(const char *pathname);
static ssize_t (*libc_getrandom)(void *buf, size_t buflen, unsigned int flags);
static int (*libc_clock_gettime)(clockid_t clockid, struct timespec *tp);
static int (*libc_stat)(const char *restrict pathname, struct stat *restrict statbuf);
static int (*libc_fstat)(int fd, struct stat *statbuf);
static int (*libc_lstat)(const char *restrict pathname, struct stat *restrict statbuf);
static int (*libc_fstatat)(int dirfd, const char *restrict pathname, struct stat *restrict statbuf, int flags);
static int (*libc_stat64)(const char *restrict pathname, struct stat64 *restrict statbuf);
static int (*libc_fstat64)(int fd, struct stat64 *statbuf);
static int (*libc_lstat64)(const char *restrict pathname, struct stat64 *restrict statbuf);
static size_t (*libc_fread)(void *ptr, size_t size, size_t nmemb, FILE *stream);
static size_t (*libc_fread_unlocked)(void *ptr, size_t size, size_t n, FILE *stream);
static size_t (*libc_fwrite)(const void *ptr, size_t size, size_t nmemb, FILE *stream);
static char* (*libc_fgets)(char *s, int size, FILE *stream);
static char* (*libc_fgets_unlocked)(char *s, int size, FILE *stream);
static FILE* (*libc_fopen)(const char *restrict pathname, const char *restrict mode);
static FILE* (*libc_fopen64)(const char *restrict pathname, const char *restrict mode);
static ssize_t (*libc_pread)(int fd, void *buf, size_t count, off_t offset);
static ssize_t (*libc_pwrite)(int fd, const void *buf, size_t count, off_t offset);
static ssize_t (*libc_pread64)(int fd, void *buf, size_t count, off64_t offset);
static ssize_t (*libc_pwrite64)(int fd, const void *buf, size_t count, off64_t offset);
static void *(*libc_mmap64)(void *addr, size_t length, int prot, int flags, int fd, off64_t offset);
static int (*libc_munmap)(void *addr, size_t length);
static int (*libc_fcntl64)(int fd, int cmd, ...);
static int (*libc_fcntl)(int fd, int cmd, ...);
static ssize_t (*libc_read)(int fd, void *buf, size_t count);
extern ssize_t __read(int fd, void *buf, size_t count);
static ssize_t (*libc_write)(int fd, const void *buf, size_t count);
extern ssize_t libc_real_write(int fd, const void *buf, size_t count);
static int (*libc_statfs)(const char *path, struct statfs *buf);
static int (*libc_fstatfs)(int fd, struct statfs *buf);
static ssize_t (*libc_getdents64)(int fd, void *dirp, size_t count);
static DIR* (*libc_opendir)(const char *name);
static int (*libc_bcmp)(const void *s1, const void *s2, size_t n);
static void (*libc_bcopy)(const void *src, void *dest, size_t n);
static void (*libc_bzero)(void *s, size_t n);
static void* (*libc_memccpy)(void *dest, const void *src, int c, size_t n);
static void* (*libc_memchr)(const void *s, int c, size_t n);
static int (*libc_memcmp)(const void *s1, const void *s2, size_t n);
static void* (*libc_memcpy)(void *dest, const void *src, size_t n);
static void* (*libc_memcpy_chk)(void *dest, const void *src, size_t len, size_t destlen);
static void* (*libc_memfrob)(void *s, size_t n);
static void* (*libc_memmem)(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen);
static void* (*libc_memmove)(void *dest, const void *src, size_t n);
static void* (*libc_memmove_chk)(void *dest, const void *src, size_t len, size_t destlen);
static void* (*libc_mempcpy)(void *restrict dest, const void *restrict src, size_t n);
static void* (*libc_memset)(void *s, int c, size_t n);
static void* (*libc_memset_chk)(void *s, int c, size_t n, size_t destlen);
static int (*libc_sigaction)(int signum, const struct sigaction *act, struct sigaction *oldact);
static char* (*libc_strcpy)(char *restrict dest, const char *src);
static void* (*libc_strcpy_chk)(void *dest, const void *src, size_t destlen);
static char* (*libc_strcat)(char *restrict dest, const char *src);
static char* (*libc_strcat_chk)(char *dest, const char *src, size_t destlen);
static char* (*libc_strncat)(char *restrict dest, const char *restrict src, size_t n);
static char* (*libc_strncat_chk)(char *dest, const char *src, size_t n, size_t destlen);
static char* (*libc_strncpy)(char *restrict dest, const char *restrict src, size_t n);
static void* (*libc_strncpy_chk)(void *dest, const void *src, size_t n, size_t destlen);
static size_t (*libc_strnlen)(const char *s, size_t maxlen);
/*
 * Fortified (_FORTIFY_SOURCE) variants of the I/O functions that write into a
 * caller-supplied buffer. Distro binaries are typically built with
 * _FORTIFY_SOURCE, which redirects read()->__read_chk(), readlink()->
 * __readlink_chk(), fread()->__fread_chk(), etc. Those redirected calls bypass
 * the plain wrappers, so the tainted destination buffer would reach the kernel
 * and fail with EFAULT. We wrap the _chk variants too and untaint the buffer
 * just like their unfortified counterparts.
 */
static ssize_t (*libc_read_chk)(int fd, void *buf, size_t nbytes, size_t buflen);
static ssize_t (*libc_pread_chk)(int fd, void *buf, size_t nbytes, off_t offset, size_t buflen);
static ssize_t (*libc_pread64_chk)(int fd, void *buf, size_t nbytes, off64_t offset, size_t buflen);
static ssize_t (*libc_readlink_chk)(const char *path, char *buf, size_t len, size_t buflen);
static ssize_t (*libc_readlinkat_chk)(int dirfd, const char *path, char *buf, size_t len, size_t buflen);
static size_t (*libc_fread_chk)(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *stream);
static size_t (*libc_fread_unlocked_chk)(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *stream);
static char* (*libc_fgets_chk)(char *s, size_t size, int n, FILE *stream);
static char* (*libc_fgets_unlocked_chk)(char *s, size_t size, int n, FILE *stream);
static char* (*libc_getcwd_chk)(char *buf, size_t size, size_t buflen);
static size_t (*libc_strspn)(const char *str1, const char *str2);
static char* (*libc_strstr)(const char *str1, const char *str2);
static size_t (*libc_strcspn)(const char *str1, const char *str2);
static int (*libc_strcoll)(const char *s1, const char *s2);
static int (*libc_strcoll_l)(const char *s1, const char *s2, locale_t loc);
static int (*libc___strcoll_l)(const char *s1, const char *s2, locale_t loc);
static int (*libc_fnmatch)(const char *pattern, const char *string, int flags);
static char* (*libc_strchrnul)(const char *s, int c);
static char* (*libc_strpbrk)(const char *s, const char *accept);
static char* (*libc_strcasestr)(const char *haystack, const char *needle);
static void* (*libc_memrchr)(const void *s, int c, size_t n);
static void* (*libc_rawmemchr)(const void *s, int c);
static char* (*libc_stpcpy)(char *restrict dest, const char *restrict src);
static char* (*libc_stpncpy)(char *restrict dest, const char *restrict src, size_t n);
static char* (*libc_stpcpy_chk)(char *dest, const char *src, size_t destlen);
static char* (*libc_stpncpy_chk)(char *dest, const char *src, size_t n, size_t destlen);
static wchar_t* (*libc_wmemmove)(wchar_t *dest, const wchar_t *src, size_t n);
static wchar_t* (*libc_wmempcpy)(wchar_t *restrict dest, const wchar_t *restrict src, size_t n);
static wchar_t* (*libc_wmemcpy)(wchar_t *restrict dest, const wchar_t *restrict src, size_t n);
static wchar_t* (*libc_wcscpy)(wchar_t *restrict dest, const wchar_t *restrict src);
static wchar_t* (*libc_wcscpy_chk)(wchar_t *dest, const wchar_t *src, size_t destlen);
static size_t (*libc_wcslen)(const wchar_t *s);
static char* (*libc_gettext)(const char * msgid);
static char* (*libc_dgettext)(const char * domainname, const char * msgid);
extern char* __dgettext(const char * domainname, const char * msgid);
extern char* __dcgettext(const char * domainname, const char * msgid, int category);
static char* (*libc_ngettext)(const char *msgid, const char *msgid_plural, unsigned long int n);
static char* (*libc_dcngettext)(const char *domainname, const char *msgid, const char *msgid_plural, unsigned long int n, int category);
static char* (*libc_setlocale)(int category, const char *locale);
static char* (*libc_textdomain)(const char * domainname);
static int (*libc_execve)(const char *pathname, char *const argv[], char *const envp[]);
static int (*libc_execv)(const char *pathname, char *const argv[]);
static int (*libc_execvp)(const char *file, char *const argv[]);
static int (*libc_execvpe)(const char *file, char *const argv[], char *const envp[]);
static ssize_t (*libc_readlink)(const char *pathname, char *buf, size_t bufsiz);
static ssize_t (*libc_readlinkat)(int dirfd, const char *pathname, char *buf, size_t bufsiz);
static int (*libc_sigprocmask)(int how, const sigset_t *set, sigset_t *oldset);
static int (*libc_pthread_sigmask)(int how, const sigset_t *set, sigset_t *oldset);
static int (*libc_pthread_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static int (*libc_pthread_mutex_init)(pthread_mutex_t *, const pthread_mutexattr_t *);
static int (*libc_pthread_cond_init)(pthread_cond_t *, const pthread_condattr_t *);
static int (*libc_pthread_mutex_lock)(pthread_mutex_t *);
static int (*libc_pthread_mutex_unlock)(pthread_mutex_t *);
static int (*libc_pthread_join)(pthread_t, void **);
static int (*libc_pthread_cond_broadcast)(pthread_cond_t *);
static int (*libc_pthread_cond_signal)(pthread_cond_t *);
static int (*libc_pthread_cond_wait)(pthread_cond_t *, pthread_mutex_t *);

struct dw_saved_sigaction {
	struct sigaction sa;
	bool valid;
};

static struct dw_saved_sigaction saved_sigsegv;
static struct dw_saved_sigaction saved_sigbus;
static struct dw_saved_sigaction saved_sigtrap;

pthread_once_t dw_init_stubs = PTHREAD_ONCE_INIT;
// size_t (*dw_strlen)(const char *s);

/*
 * Get the address for all the wrapped libc functions. Some of these functions
 * may get called very early. Therefore we do check for initialization right
 * before use with the iss() macro.
 */
void dw_init_syscall_stubs()
{
	/*
	 * Use glibc's optimized (SIMD) strlen for the per-wrapper length and
	 * bounds computations. It is always called on the untainted copy, so it
	 * does not take the tainted-pointer fault, but it still faults if the
	 * scan reaches unmapped memory before a NUL; wrappers scan strings through
	 * dw_checked_strnlen, which bounds the scan by the object and by n (it
	 * uses this only for unprotected strings with no limit). Fall back to our
	 * byte-at-a-time dw_strlen only if the
	 * symbol cannot be resolved, since nearly every string wrapper depends on
	 * libc_strlen.
	 */
	libc_strlen = dlsym_check(RTLD_NEXT, "strlen");
	if (libc_strlen == NULL)
		libc_strlen = dw_strlen;
	libc_strchr = dlsym_check(RTLD_NEXT, "strchr");
	libc_strrchr = dlsym_check(RTLD_NEXT, "strrchr");
	libc_strcmp = dlsym_check(RTLD_NEXT, "strcmp");
	libc_strcasecmp = dlsym_check(RTLD_NEXT, "strcasecmp");
	libc_strncmp = dlsym_check(RTLD_NEXT, "strncmp");
	libc_strncasecmp = dlsym_check(RTLD_NEXT, "strncasecmp");
	libc_fputs = dlsym_check(RTLD_NEXT, "fputs");
	libc_puts = dlsym_check(RTLD_NEXT, "puts");
	libc_open = dlsym_check(RTLD_NEXT, "open");
	libc_open64 = dlsym_check(RTLD_NEXT, "open64");
	libc_openat = dlsym_check(RTLD_NEXT, "openat");
	libc_creat = dlsym_check(RTLD_NEXT, "creat");
	libc_access = dlsym_check(RTLD_NEXT, "access");
	libc_mkdir = dlsym_check(RTLD_NEXT, "mkdir");
	libc_rmdir = dlsym_check(RTLD_NEXT, "rmdir");
	libc_rename = dlsym_check(RTLD_NEXT, "rename");
	libc_unlink = dlsym_check(RTLD_NEXT, "unlink");
	libc_getcwd = dlsym_check(RTLD_NEXT, "getcwd");
	libc_getrandom = dlsym_check(RTLD_NEXT, "getrandom");
	libc_clock_gettime = dlsym_check(RTLD_NEXT, "clock_gettime");
	libc_stat = dlsym_check(RTLD_NEXT, "stat");
	libc_fstat = dlsym_check(RTLD_NEXT, "fstat");
	libc_lstat = dlsym_check(RTLD_NEXT, "lstat");
	libc_fstatat = dlsym_check(RTLD_NEXT, "fstatat");
	libc_stat64 = dlsym_check(RTLD_NEXT, "stat64");
	libc_fstat64 = dlsym_check(RTLD_NEXT, "fstat64");
	libc_lstat64 = dlsym_check(RTLD_NEXT, "lstat64");
	libc_fread = dlsym_check(RTLD_NEXT, "fread");
	libc_fread_unlocked = dlsym_check(RTLD_NEXT, "fread_unlocked");
	libc_fwrite = dlsym_check(RTLD_NEXT, "fwrite");
	libc_fgets = dlsym_check(RTLD_NEXT, "fgets");
	libc_fgets_unlocked = dlsym_check(RTLD_NEXT, "fgets_unlocked");
	libc_fopen = dlsym_check(RTLD_NEXT, "fopen");
	libc_fopen64 = dlsym_check(RTLD_NEXT, "fopen64");
	libc_pread = dlsym_check(RTLD_NEXT, "pread");
	libc_pwrite = dlsym_check(RTLD_NEXT, "pwrite");
	libc_pread64 = dlsym_check(RTLD_NEXT, "pread64");
	libc_pwrite64 = dlsym_check(RTLD_NEXT, "pwrite64");
	libc_mmap64 = dlsym_check(RTLD_NEXT, "mmap64");
	libc_munmap = dlsym_check(RTLD_NEXT, "munmap");
	libc_fcntl64 = dlsym_check(RTLD_NEXT, "fcntl64");
	libc_fcntl = dlsym_check(RTLD_NEXT, "fcntl");
	libc_read = __read; // dlsym_check(RTLD_NEXT, "read");
	libc_write = dlsym_check(RTLD_NEXT, "write");
	libc_statfs = dlsym_check(RTLD_NEXT, "statfs");
	libc_fstatfs = dlsym_check(RTLD_NEXT, "fstatfs");
	libc_getdents64 = dlsym_check(RTLD_NEXT, "getdents64");
	libc_bcmp = dlsym_check(RTLD_NEXT, "bcmp");
	libc_bcopy = dlsym_check(RTLD_NEXT, "bcopy");
	libc_bzero = dlsym_check(RTLD_NEXT, "bzero");
	libc_memccpy = dlsym_check(RTLD_NEXT, "memccpy");
	libc_memchr = dlsym_check(RTLD_NEXT, "memchr");
	libc_memcmp = dlsym_check(RTLD_NEXT, "memcmp");
	libc_memcpy = dlsym_check(RTLD_NEXT, "memcpy");
	libc_memcpy_chk = dlsym_check(RTLD_NEXT, "__memcpy_chk");
	libc_memfrob = dlsym_check(RTLD_NEXT, "memfrob");
	libc_memmem = dlsym_check(RTLD_NEXT, "memmem");
	libc_memmove = dlsym_check(RTLD_NEXT, "memmove");
	libc_memmove_chk = dlsym_check(RTLD_NEXT, "__memmove_chk");
	libc_mempcpy = dlsym_check(RTLD_NEXT, "mempcpy");
	libc_memset = dlsym_check(RTLD_NEXT, "memset");
	libc_memset_chk = dlsym_check(RTLD_NEXT, "__memset_chk");
	libc_sigaction = dlsym_check(RTLD_NEXT, "sigaction");
	libc_sigprocmask = dlsym_check(RTLD_NEXT, "sigprocmask");
	libc_pthread_sigmask = dlsym_check(RTLD_NEXT, "pthread_sigmask");
	libc_strcpy = dlsym_check(RTLD_NEXT, "strcpy");
	libc_strcpy_chk = dlsym_check(RTLD_NEXT, "__strcpy_chk");
	libc_strcat = dlsym_check(RTLD_NEXT, "strcat");
	libc_strcat_chk = dlsym_check(RTLD_NEXT, "__strcat_chk");
	libc_strncat = dlsym_check(RTLD_NEXT, "strncat");
	libc_strncat_chk = dlsym_check(RTLD_NEXT, "__strncat_chk");
	libc_strncpy = dlsym_check(RTLD_NEXT, "strncpy");
	libc_strncpy_chk = dlsym_check(RTLD_NEXT, "__strncpy_chk");
	libc_strnlen = dlsym_check(RTLD_NEXT, "strnlen");
	libc_read_chk = dlsym_check(RTLD_NEXT, "__read_chk");
	libc_pread_chk = dlsym_check(RTLD_NEXT, "__pread_chk");
	libc_pread64_chk = dlsym_check(RTLD_NEXT, "__pread64_chk");
	libc_readlink_chk = dlsym_check(RTLD_NEXT, "__readlink_chk");
	libc_readlinkat_chk = dlsym_check(RTLD_NEXT, "__readlinkat_chk");
	libc_fread_chk = dlsym_check(RTLD_NEXT, "__fread_chk");
	libc_fread_unlocked_chk = dlsym_check(RTLD_NEXT, "__fread_unlocked_chk");
	libc_fgets_chk = dlsym_check(RTLD_NEXT, "__fgets_chk");
	libc_fgets_unlocked_chk = dlsym_check(RTLD_NEXT, "__fgets_unlocked_chk");
	libc_getcwd_chk = dlsym_check(RTLD_NEXT, "__getcwd_chk");
	libc_strspn = dlsym_check(RTLD_NEXT, "strspn");
	libc_strcspn = dlsym_check(RTLD_NEXT, "strcspn");
	libc_strstr = dlsym_check(RTLD_NEXT, "strstr");
	libc_strcoll = dlsym_check(RTLD_NEXT, "strcoll");
	libc_strcoll_l = dlsym_check(RTLD_NEXT, "strcoll_l");
	libc___strcoll_l = dlsym_check(RTLD_NEXT, "__strcoll_l");
	libc_fnmatch = dlsym_check(RTLD_NEXT, "fnmatch");
	libc_strchrnul = dlsym_check(RTLD_NEXT, "strchrnul");
	libc_strpbrk = dlsym_check(RTLD_NEXT, "strpbrk");
	libc_strcasestr = dlsym_check(RTLD_NEXT, "strcasestr");
	libc_memrchr = dlsym_check(RTLD_NEXT, "memrchr");
	libc_rawmemchr = dlsym_check(RTLD_NEXT, "rawmemchr");
	libc_stpcpy = dlsym_check(RTLD_NEXT, "stpcpy");
	libc_stpncpy = dlsym_check(RTLD_NEXT, "stpncpy");
	libc_stpcpy_chk = dlsym_check(RTLD_NEXT, "__stpcpy_chk");
	libc_stpncpy_chk = dlsym_check(RTLD_NEXT, "__stpncpy_chk");
	libc_wmemmove = dlsym_check(RTLD_NEXT, "wmemmove");
	libc_wmempcpy = dlsym_check(RTLD_NEXT, "wmempcpy");
	libc_wmemcpy = dlsym_check(RTLD_NEXT, "wmemcpy");
	libc_wcscpy = dlsym_check(RTLD_NEXT, "wcscpy");
	libc_wcscpy_chk = dlsym_check(RTLD_NEXT, "__wcscpy_chk");
	libc_wcslen = dlsym_check(RTLD_NEXT, "wcslen");
	libc_gettext = dlsym_check(RTLD_NEXT, "gettext");
	libc_dgettext = __dgettext; // dlsym_check(RTLD_NEXT, "dgettext ");
	libc_ngettext = dlsym_check(RTLD_NEXT, "ngettext");
	libc_dcngettext = dlsym_check(RTLD_NEXT, "dcngettext");
	libc_setlocale = dlsym_check(RTLD_NEXT, "setlocale");
	libc_opendir = dlsym_check(RTLD_NEXT, "opendir");
	libc_textdomain = dlsym_check(RTLD_NEXT, "textdomain");
	libc_execve = dlsym_check(RTLD_NEXT, "execve");
	libc_execv = dlsym_check(RTLD_NEXT, "execv");
	libc_execvp = dlsym_check(RTLD_NEXT, "execvp");
	libc_execvpe = dlsym_check(RTLD_NEXT, "execvpe");
	libc_readlink = dlsym_check(RTLD_NEXT, "readlink");
	libc_readlinkat = dlsym_check(RTLD_NEXT, "readlinkat");
	libc_pthread_create = dlsym_check(RTLD_NEXT, "pthread_create");
	libc_pthread_cond_init = dlsym_check(RTLD_NEXT, "pthread_cond_init");
	libc_pthread_mutex_init = dlsym_check(RTLD_NEXT, "pthread_mutex_init");
	libc_pthread_cond_wait = dlsym_check(RTLD_NEXT, "pthread_cond_wait");
	libc_pthread_cond_broadcast = dlsym_check(RTLD_NEXT, "pthread_cond_broadcast");
	libc_pthread_cond_signal = dlsym_check(RTLD_NEXT, "pthread_cond_signal");
	libc_pthread_join = dlsym_check(RTLD_NEXT, "pthread_join");
	libc_pthread_mutex_lock = dlsym_check(RTLD_NEXT, "pthread_mutex_lock");
	libc_pthread_mutex_unlock = dlsym_check(RTLD_NEXT, "pthread_mutex_unlock");
}

/* Make it shorter, every function calls those */
#define sin() dw_sin()
#define sout() dw_sout()

/*
 * Some applications and runtime environments (e.g., Fortran) might set their
 * own signal handlers. Therefore, we wrap glibc sigaction and signal functions to
 * prevent the overwriting of MallocSan's handlers (i.e., SIGSEGV, SIGBUS, and SIGTRAP),
 * which are critical for its operation.
 */
static inline bool monitor_signal(int signum)
{
	return signum == SIGSEGV || signum == SIGBUS || signum == SIGTRAP;
}

static inline struct dw_saved_sigaction *get_saved_sig_handler(int signum)
{
	switch (signum)
	{
	case SIGSEGV:
		return &saved_sigsegv;
	case SIGBUS:
		return &saved_sigbus;
	case SIGTRAP:
		return &saved_sigtrap;
	default:
		return NULL;
	}
}

static inline bool is_libpatch_sigtrap_handler(const struct sigaction *act)
{
	if (act == NULL)
		return false;

	if ((act->sa_flags & SA_SIGINFO) && act->sa_sigaction != NULL)
		return act->sa_sigaction == libpatch_on_trap;

	return (void (*)(int))act->sa_handler == (void (*)(int))libpatch_on_trap;
}

static inline bool save_latest_handler(int signum, const struct sigaction *act)
{
	struct dw_saved_sigaction *handler = get_saved_sig_handler(signum);
	if (handler == NULL || act == NULL)
		return false;

	handler->sa = *act;
	handler->valid = true;
	return true;
}

bool get_saved_sigaction(int signum, struct sigaction *sa)
{
	struct dw_saved_sigaction *handler = get_saved_sig_handler(signum);

	if (handler == NULL || !handler->valid)
		return false;

	*sa = handler->sa;
	return true;
}

int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact)
{
	sin();

	if (!monitor_signal(signum)) {
		if (act != NULL) {
			struct sigaction sanitized = *act;
			sigdelset(&sanitized.sa_mask, SIGSEGV);
			sigdelset(&sanitized.sa_mask, SIGBUS);
			sigdelset(&sanitized.sa_mask, SIGTRAP);
			int ret = libc_sigaction(signum, &sanitized, oldact);
			sout();
			return ret;
		}
		int ret = libc_sigaction(signum, act, oldact);
		sout();
		return ret;
	}

	// If act is NULL, we just return the old action as info
	if (oldact != NULL) {
		struct dw_saved_sigaction *entry = get_saved_sig_handler(signum);

		if (entry != NULL && entry->valid)
			*oldact = entry->sa;
		else {
			memset(oldact, 0, sizeof(*oldact));
			oldact->sa_handler = SIG_DFL;
			sigemptyset(&oldact->sa_mask);
		}
	}

	if (act == NULL) {
		sout();
		return 0;
	}

	// If the signal is SIGTRAP, we allow setting it only once
	if (signum == SIGTRAP) {
		/*
		 * we skip saving libpatch's SIGTRAP handler.
		 */
		if (is_libpatch_sigtrap_handler(act)) {
			int ret = libc_sigaction(signum, act, NULL);
			sout();
			return ret;
		}

		struct dw_saved_sigaction *entry_any = get_saved_sig_handler(signum);
		if (entry_any != NULL && entry_any->valid &&
			(act->sa_sigaction == entry_any->sa.sa_sigaction ||
			(void (*)(int))act->sa_handler == (void (*)(int))entry_any->sa.sa_handler)) {
			(void)save_latest_handler(signum, act);
			sout();
			return 0;
		}

		(void)save_latest_handler(signum, act);
		DW_LOG(WARNING, WRAP, "[%u] Blocked attempt to overwrite the SIGTRAP handler\n", gettid());
		sout();
		return 0;
	}

	// If the action carries out our SIGSEGV and SIGBUS handlers, we let it pass through
	if (act->sa_sigaction == signal_protected ||
		(void (*)(int))act->sa_handler == (void (*)(int))signal_protected) {
		int ret = libc_sigaction(signum, act, NULL);
		sout();
		return ret;
	}

	// Otherwise, always save the latest handler provided by the tracee
	(void)save_latest_handler(signum, act);

	void *user_handler = NULL;
	if ((act->sa_flags & SA_SIGINFO) && act->sa_sigaction)
		user_handler = (void *)act->sa_sigaction;
	else
		user_handler = (void *)act->sa_handler;

	DW_LOG(WARNING, WRAP, "[%u] Updated the saved %s handler to %p\n", gettid(),
		   signum == SIGSEGV ? "SIGSEGV" : "SIGBUS", user_handler);

	struct sigaction replacement = *act;

	replacement.sa_sigaction = signal_protected;
	replacement.sa_handler = (void (*)(int))signal_protected;
	replacement.sa_flags |= SA_SIGINFO;

	int ret = libc_sigaction(signum, &replacement, NULL);
	sout();
	return ret;
}

sighandler_t signal(int signum, sighandler_t handler)
{
	struct sigaction act;
	struct sigaction oldact;

	sin();
	__builtin_memset(&act, 0, sizeof(act));
	act.sa_handler = handler;
	sigemptyset(&act.sa_mask);

#ifdef SA_RESTART
	act.sa_flags = SA_RESTART;
#else
	act.sa_flags = 0;
#endif

	sout();
	if (sigaction(signum, &act, &oldact) < 0)
		return SIG_ERR;

	return oldact.sa_handler;
}

int dw_libc_sigaction(int signum, const struct sigaction *act)
{
	sin();
	int ret = libc_sigaction(signum, act, NULL);
	sout();
	return ret;
}

/*
 * Keep the fault signals MallocSan runs on deliverable.
 *
 * Tainting works by making pointers non-canonical, so every instrumented access
 * raises a synchronous SIGSEGV that our handler services. A synchronous fault
 * whose signal is *blocked* cannot be delivered to a handler at all: the kernel
 * forces the default action and kills the task outright. The handler never runs,
 * so there is not even a diagnostic -- the process just dies.
 *
 * Applications do block signals wholesale. dash does exactly that around its
 * vfork(): `sigprocmask(SIG_SETMASK, ~[RTMIN RT_1], NULL)` blocks SIGSEGV, then
 * vfork()s, and the child is killed by its first tainted access. That made
 * anything running a shell -- system(), popen() -- die under MallocSan.
 *
 * So filter the fault signals out of anything the application tries to block.
 * SIG_UNBLOCK needs no filtering: unblocking is always safe. This is the same
 * approach the other sanitizers take, and it is not observable to a correct
 * program: a process that blocks SIGSEGV has no way to handle a synchronous
 * fault on it anyway, so the only behaviour we remove is "die without a
 * diagnostic".
 *
 * The reported oldset is the real mask, which therefore never shows the fault
 * signals as blocked even if the application asked for that. Save/restore
 * round-trips still work; only a query that expects to read back its own
 * (impossible) request sees a difference.
 */
static inline const sigset_t *dw_filter_fault_signals(int how, const sigset_t *set,
						      sigset_t *scratch)
{
	if (set == NULL || (how != SIG_BLOCK && how != SIG_SETMASK))
		return set;

	*scratch = *set;
	sigdelset(scratch, SIGSEGV);
	sigdelset(scratch, SIGBUS);
	sigdelset(scratch, SIGTRAP);
	sigdelset(scratch, SIGILL);
	return scratch;
}

int sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
	sin();
	sigset_t scratch;
	const sigset_t *nset = dw_filter_fault_signals(how,
			(const sigset_t *)dw_unprotect((void *)set), &scratch);
	sigset_t *nold = oldset ? (sigset_t *)dw_unprotect(oldset) : NULL;
	if (set) dw_check_access((void *)set, sizeof(sigset_t));
	if (oldset) dw_check_access(oldset, sizeof(sigset_t));
	int ret = libc_sigprocmask(how, nset, nold);
	sout();
	return ret;
}

int pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset)
{
	sin();
	sigset_t scratch;
	const sigset_t *nset = dw_filter_fault_signals(how,
			(const sigset_t *)dw_unprotect((void *)set), &scratch);
	sigset_t *nold = oldset ? (sigset_t *)dw_unprotect(oldset) : NULL;
	if (set) dw_check_access((void *)set, sizeof(sigset_t));
	if (oldset) dw_check_access(oldset, sizeof(sigset_t));
	int ret = libc_pthread_sigmask(how, nset, nold);
	sout();
	return ret;
}

/*
 * For each tainted pointer passed to a wrapper, we could eventually check if it
 * is accessed properly, given the semantics of the function called and the
 * bounds of the pointed object. The replacements for libc functions for now
 * simply remove the taint before calling the replaced functions. In some cases,
 * the taint must be reapplied. For instance, the memccpy function copies a
 * string to a certain character then returns a pointer to that character. This
 * pointer may be derived from a tainted pointer and the taint must be carried
 * to it from the dest pointer.
 */

/*
 * Checked string scans.
 *
 * A string's length is not known before it is scanned, so the bounds of a
 * protected string are taken from its object first, and glibc's strnlen scans
 * at most the bytes left in it. Scanning first and checking afterwards would
 * run past the end of an unterminated object, and could fault on unmapped
 * memory before the report. glibc's SIMD strnlen may load a few bytes past its
 * limit, but only within an aligned block on the page holding the limit's last
 * byte, so it cannot fault there; those loads use the untainted pointer and are
 * not checked.
 */

/*
 * Length of the string s (ns is its untainted copy), reading at most maxlen
 * bytes as strnlen(s, maxlen) does; SIZE_MAX means no limit. The bytes read,
 * up to and including the NUL or maxlen bytes, are checked against the object
 * of s. When the object ends before both, the first byte past it is reported,
 * then the scan continues unchecked, as libc would.
 */
static size_t dw_checked_strnlen(const char *s, const char *ns, size_t maxlen)
{
	size_t avail;

	if (maxlen == 0)
		return 0;
	if (!dw_object_avail(s, &avail))
		return maxlen == SIZE_MAX ? libc_strlen(ns) : libc_strnlen(ns, maxlen);

	size_t lim = MIN(avail, maxlen);
	size_t len = libc_strnlen(ns, lim);
	if (likely(len < lim || lim == maxlen))
		return len;

	/* No NUL within the object and the routine reads on: the next byte is out of bounds. */
	dw_check_access(s, avail + 1);
	return avail + (maxlen == SIZE_MAX ? libc_strlen(ns + avail)
					   : libc_strnlen(ns + avail, maxlen - avail));
}

/* Check that s is a NUL-terminated string within its object; return its length. */
static inline size_t dw_check_string(const char *s, const char *ns)
{
	return dw_checked_strnlen(s, ns, SIZE_MAX);
}

/*
 * Compare s1 and s2 over at most n bytes (SIZE_MAX: no limit) with ncmp, the
 * bounded libc routine (strncmp or strncasecmp), or cmp, its unbounded form.
 * Only the bytes the comparison reads are checked: up to the first difference
 * or NUL, at most n. The comparison is first run within both objects; it reads
 * past one only if all the bytes up to that object's end are equal and none is
 * a NUL.
 */
static int dw_checked_strncmp(const char *s1, const char *s2, size_t n,
			      int (*ncmp)(const char *, const char *, size_t),
			      int (*cmp)(const char *, const char *))
{
	const char *ns1 = dw_unprotect(s1), *ns2 = dw_unprotect(s2);
	size_t avail1 = SIZE_MAX, avail2 = SIZE_MAX;

	if (n == 0)
		return 0;
	dw_object_avail(s1, &avail1);
	dw_object_avail(s2, &avail2);

	size_t m = MIN(n, MIN(avail1, avail2));
	if (m == SIZE_MAX)		/* no limit and no bound: plain libc call */
		return cmp(ns1, ns2);

	int ret = ncmp(ns1, ns2, m);
	if (ret != 0 || m == n)
		return ret;
	/* The first m bytes are equal; a NUL among them ends the comparison. */
	if (libc_strnlen(ns1, m) < m)
		return 0;

	/* The comparison goes on to byte m, past the end of the shorter object. */
	if (avail1 == m)
		dw_check_access(s1, avail1 + 1);
	if (avail2 == m)
		dw_check_access(s2, avail2 + 1);
	return n == SIZE_MAX ? cmp(ns1, ns2) : ncmp(ns1, ns2, n);
}

size_t strlen(const char *s) { sin(); char *ns = (char *) dw_unprotect((void *) s); size_t ret = dw_check_string(s, ns); sout(); return ret; }

static inline void fputc_wrapper(char c, void *extra_arg)
{
	FILE *fp = (FILE *) extra_arg;
	fputc(c, fp);
}

static inline void dputc_wrapper(char c, void *extra_arg)
{
	int fd = (int) ((uintptr_t) extra_arg);
	libc_write(fd, &c, 1);
}

int __fprintf_chk(FILE *stream, int flag, const char *format, ...)
{
	va_list arg;
	va_start(arg, format);
	const int ret = vfctprintf(fputc_wrapper, (void *) stream, format, arg);
	va_end(arg);
	return ret;
}

int fprintf(FILE *stream, const char *format, ...)
{
	va_list arg;
	va_start(arg, format);
	const int ret = vfctprintf(fputc_wrapper, (void *) stream, format, arg);
	va_end(arg);
	return ret;
}

int dprintf(int fd, const char *format, ...)
{
	va_list arg;
	va_start(arg, format);
	const int ret = vfctprintf(dputc_wrapper, (void *) ((uintptr_t) fd), format, arg);
	va_end(arg);
	return ret;
}

int __printf_chk(int flag, const char *format, ...)
{
	va_list arg;
	va_start(arg, format);
	const int ret = vfctprintf(fputc_wrapper, (void *) stdout, format, arg);
	va_end(arg);
	return ret;
}

extern int dw_vsnprintf(char *restrict s, size_t n, const char *restrict fmt, va_list ap)
    __asm__("vsnprintf");

int __sprintf_chk(char *s, int flag, size_t os, const char *fmt, ...)
{
	(void)flag;
	(void)os;

	va_list arg;
	va_start(arg, fmt);
	const int ret = vsprintf(s, fmt, arg);
	va_end(arg);
	return ret;
}

int __snprintf_chk(char *s, size_t maxlen, int flag, size_t os, const char *fmt, ...)
{
	va_list arg;
	va_start(arg, fmt);

	if (os == (size_t)-1 || os > maxlen)
		os = maxlen;

	const int ret = dw_vsnprintf(s, os, fmt, arg);
	va_end(arg);
	return ret;
}

int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t os, const char *fmt, va_list ap)
{
	if (os == (size_t) -1 || os > maxlen)
		os = maxlen;
	return dw_vsnprintf(s, os, fmt, ap);
}

int vfprintf(FILE *restrict stream, const char *restrict format, va_list arg)
{
	return vfctprintf(fputc_wrapper, (void *) stream, format, arg);
}

int __vfprintf_chk(FILE *restrict stream, int flag, const char *restrict format, va_list arg)
{
	(void)flag;
	return vfctprintf(fputc_wrapper, (void *) stream, format, arg);
}

int vdprintf(int fd, const char *restrict format, va_list arg)
{
	return vfctprintf(dputc_wrapper, (void *) ((uintptr_t) fd), format, arg);
}

int vasprintf(char **strp, const char *format, va_list ap)
{
	sin();

	char **nstrp = (char **)dw_unprotect((void *)strp);
	dw_check_access((void *)strp, sizeof(*strp));

	va_list ap2;
	va_copy(ap2, ap);
	int len = dw_vsnprintf(NULL, 0, format, ap2);
	va_end(ap2);

	if (len < 0)
	{
		*nstrp = NULL;
		sout();
		return -1;
	}

	char *buf = (char *)__libc_malloc((size_t)len + 1);
	if (buf == NULL)
	{
		*nstrp = NULL;
		sout();
		return -1;
	}

	(void)dw_vsnprintf(buf, (size_t)len + 1, format, ap);
	*nstrp = buf;

	sout();
	return len;
}

char *strchr(const char *s, int c) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); char *ret = libc_strchr(ns, c); sout(); if(ret == NULL) return ret; return (char *)dw_reprotect(ret, s); }
char *strrchr(const char *s, int c) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); char *ret = libc_strrchr(ns, c); sout(); if(ret == NULL) return ret; return (char *)dw_reprotect(ret, s); }
int strcmp(const char *s1, const char *s2) { sin(); int ret = dw_checked_strncmp(s1, s2, SIZE_MAX, libc_strncmp, libc_strcmp); sout(); return ret; }
int strcasecmp(const char *s1, const char *s2) { sin(); int ret = dw_checked_strncmp(s1, s2, SIZE_MAX, libc_strncasecmp, libc_strcasecmp); sout(); return ret; }
int strncmp(const char *s1, const char *s2, size_t n) { sin(); int ret = dw_checked_strncmp(s1, s2, n, libc_strncmp, libc_strcmp); sout(); return ret; }
int strncasecmp(const char *s1, const char *s2, size_t n) { sin(); int ret = dw_checked_strncmp(s1, s2, n, libc_strncasecmp, libc_strcasecmp); sout(); return ret; }
int fputs(const char *restrict s, FILE *restrict stream) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); int ret = libc_fputs(ns, stream); sout(); return ret; }
int puts(const char *s) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); int ret = libc_puts(ns); sout(); return ret; }

// Open can take 2 or 3 arguments, we handle it just like glibc does it internally.
int open(const char *pathname, int flags, ...)
{
	sin();
	mode_t mode = 0;
	if (__OPEN_NEEDS_MODE(flags)) {
		va_list arg;
		va_start(arg, flags);
		mode = va_arg(arg, mode_t);
		va_end(arg);
	}
	char *npathname = dw_unprotect((void *) pathname);
	dw_check_string(pathname, npathname);
	int ret = libc_open(npathname, flags, mode);
	sout();
	return ret;
}


int open64(const char *pathname, int flags, ...)
{
	sin();
	mode_t mode = 0;
	if (__OPEN_NEEDS_MODE(flags))
	{
		va_list arg;
		va_start(arg, flags);
		mode = va_arg(arg, mode_t);
		va_end(arg);
	}
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	int ret;
	if (libc_open64)
		ret = libc_open64(npathname, flags, mode);
	else
		ret = libc_open(npathname, flags, mode);
	sout();
	return ret;
}

FILE *fopen(const char *restrict pathname, const char *restrict mode)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	char *nmode = dw_unprotect((void *)mode);
	dw_check_string(mode, nmode);
	FILE *ret = libc_fopen ? libc_fopen(npathname, nmode) : NULL;
	sout();
	return ret;
}

FILE *fopen64(const char *restrict pathname, const char *restrict mode)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	char *nmode = dw_unprotect((void *)mode);
	dw_check_string(mode, nmode);
	FILE *ret = NULL;
	if (libc_fopen64)
		ret = libc_fopen64(npathname, nmode);
	else if (libc_fopen)
		ret = libc_fopen(npathname, nmode);
	sout();
	return ret;
}

int openat(int dirfd, const char *pathname, int flags, ...)
{
	sin();
	mode_t mode = 0;
	if (__OPEN_NEEDS_MODE(flags)) {
		va_list arg;
		va_start(arg, flags);
		mode = va_arg(arg, mode_t);
		va_end(arg);
	}
	char *npathname = dw_unprotect((void *) pathname);
	dw_check_string(pathname, npathname);
	int ret = libc_openat(dirfd, npathname, flags, mode);
	sout();
	return ret;
}

int creat(const char *pathname, mode_t mode) { sin(); char *npathname = dw_unprotect((void *)pathname); dw_check_string(pathname, npathname); int ret = libc_creat(npathname, mode); sout(); return ret; }
int access(const char *pathname, int mode)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	int ret = libc_access(npathname, mode);
	sout();
	return ret;
}

int mkdir(const char *pathname, mode_t mode)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	int ret = libc_mkdir(npathname, mode);
	sout();
	return ret;
}

int rmdir(const char *pathname)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	int ret = libc_rmdir(npathname);
	sout();
	return ret;
}

int rename(const char *oldpath, const char *newpath)
{
	sin();
	char *noldpath = dw_unprotect((void *)oldpath);
	char *nnewpath = dw_unprotect((void *)newpath);
	dw_check_string(oldpath, noldpath);
	dw_check_string(newpath, nnewpath);
	int ret = libc_rename(noldpath, nnewpath);
	sout();
	return ret;
}

int unlink(const char *pathname) { sin(); char *npathname = dw_unprotect((void *)pathname); dw_check_string(pathname, npathname); int ret = libc_unlink(npathname); sout(); return ret; }
char *getcwd(char *buf, size_t size)
{
	sin();
	char *nbuf = dw_unprotect((void *)buf);
	dw_check_access((void *)buf, size);
	char *ret = libc_getcwd(nbuf, size);
	sout();
	if (ret == nbuf)
		return buf;
	return ret;
}
int clock_gettime(clockid_t clockid, struct timespec *tp) { sin(); dw_check_access((void *)tp, sizeof(struct timespec)); struct timespec *ntp = (struct timespec *)dw_unprotect((void *)tp); int ret = libc_clock_gettime(clockid, ntp); sout(); return ret; }
ssize_t readlink(const char *pathname, char *buf, size_t bufsiz)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	dw_check_access((void *)buf, bufsiz);
	char *nbuf = dw_unprotect(buf);
	ssize_t ret = libc_readlink(npathname, nbuf, bufsiz);
	sout();
	return ret;
}
ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) { sin(); dw_check_access((void *)buf, buflen); ssize_t ret = libc_getrandom(dw_unprotect(buf), buflen, flags); sout(); return ret; }
int stat(const char *restrict pathname, struct stat *restrict statbuf) { sin(); char *npathname = dw_unprotect((void *)pathname); dw_check_string(pathname, npathname); dw_check_access((void *)statbuf, sizeof(struct stat)); int ret = libc_stat(npathname, (struct stat *)dw_unprotect((void *)statbuf)); sout(); return ret; }
int stat64(const char *restrict pathname, struct stat64 *restrict statbuf)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	dw_check_access((void *)statbuf, sizeof(struct stat64));
	struct stat64 *nstatbuf = (struct stat64 *)dw_unprotect((void *)statbuf);
	int ret = libc_stat64 ? libc_stat64(npathname, nstatbuf)
						  : libc_stat(npathname, (struct stat *)nstatbuf);
	sout();
	return ret;
}

int fstat(int fd, struct stat *statbuf) { sin(); dw_check_access((void *)statbuf, sizeof(struct stat)); int ret = libc_fstat(fd, (struct stat *)dw_unprotect(statbuf)); sout(); return ret; }

int fstat64(int fd, struct stat64 *statbuf)
{
	sin();
	dw_check_access((void *)statbuf, sizeof(struct stat64));
	struct stat64 *nstatbuf = (struct stat64 *)dw_unprotect(statbuf);
	int ret = libc_fstat64 ? libc_fstat64(fd, nstatbuf) : libc_fstat(fd, (struct stat *)nstatbuf);
	sout();
	return ret;
}
int lstat(const char *restrict pathname, struct stat *restrict statbuf) { sin(); char *npathname = dw_unprotect((void *)pathname); dw_check_string(pathname, npathname); dw_check_access((void *)statbuf, sizeof(struct stat)); int ret = libc_lstat(npathname, (struct stat *)dw_unprotect((void *)statbuf)); sout(); return ret; }

int lstat64(const char *restrict pathname, struct stat64 *restrict statbuf)
{
	sin();
	char *npathname = dw_unprotect((void *)pathname);
	dw_check_string(pathname, npathname);
	dw_check_access((void *)statbuf, sizeof(struct stat64));
	struct stat64 *nstatbuf = (struct stat64 *)dw_unprotect((void *)statbuf);
	int ret = libc_lstat64 ? libc_lstat64(npathname, nstatbuf) : libc_lstat(npathname, (struct stat *)nstatbuf);
	sout();
	return ret;
}
int fstatat(int dirfd, const char *restrict pathname, struct stat *restrict statbuf, int flags) { sin(); char *npathname = dw_unprotect((void *)pathname); dw_check_string(pathname, npathname); dw_check_access((void *)statbuf, sizeof(struct stat)); int ret = libc_fstatat(dirfd, npathname, (struct stat *)dw_unprotect((void *)statbuf), flags); sout(); return ret; }

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) { sin(); dw_check_access(ptr, size * nmemb); size_t ret = libc_fread(dw_unprotect(ptr), size, nmemb, stream); sout(); return ret; }
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) { sin(); dw_check_access(ptr, size * nmemb); size_t ret = libc_fwrite((const void *)dw_unprotect(ptr), size, nmemb, stream); sout(); return ret; }
ssize_t pread(int fd, void *buf, size_t count, off_t offset) { sin(); dw_check_access(buf, count); ssize_t ret = libc_pread(fd, dw_unprotect(buf), count, offset); sout(); return ret; }
ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) { sin(); dw_check_access(buf, count); ssize_t ret = libc_pwrite(fd, (const void *)dw_unprotect(buf), count, offset); sout(); return ret; }
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset)
{
	sin();
	dw_check_access(buf, count);
	void *nbuf = dw_unprotect(buf);
	ssize_t ret = libc_pread64 ? libc_pread64(fd, nbuf, count, offset)
							   : libc_pread(fd, nbuf, count, (off_t)offset);
	sout();
	return ret;
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset)
{
	sin();
	dw_check_access(buf, count);
	const void *nbuf = (const void *)dw_unprotect(buf);
	ssize_t ret = libc_pwrite64 ? libc_pwrite64(fd, nbuf, count, offset)
								: libc_pwrite(fd, nbuf, count, (off_t)offset);
	sout();
	return ret;
}
void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off64_t offset) { sin(); void *ret = libc_mmap64 ? libc_mmap64(dw_unprotect(addr), length, prot, flags, fd, offset) : mmap(dw_unprotect(addr), length, prot, flags, fd, (off_t)offset); sout(); return ret; }
int munmap(void *addr, size_t length) { sin(); int ret = libc_munmap ? libc_munmap(dw_unprotect(addr), length) : -1; sout(); return ret; }
/*
 * Shared taint handling for fcntl/fcntl64. The optional third argument has
 * already been read as a pointer-sized word (exactly as glibc's own fcntl
 * does), so it is forwarded intact for every command instead of being dropped.
 * Commands that take a pointer have it bounds-checked and unprotected; for
 * everything else the word is unprotected defensively: an int argument carries
 * no taint bits and passes through unchanged, and no-argument commands ignore
 * it (as the kernel does).
 */
static int dw_fcntl_dispatch(int fd, int cmd, void *arg3, size_t flock_size, int (*real)(int, int, ...))
{
	switch (cmd)
	{
	/* struct flock * argument, including the open file description locks. */
	case F_SETLK:
	case F_SETLKW:
	case F_GETLK:
#ifdef F_OFD_SETLK
	case F_OFD_SETLK:
	case F_OFD_SETLKW:
	case F_OFD_GETLK:
#endif
		dw_check_access(arg3, flock_size);
		return real(fd, cmd, dw_unprotect(arg3));

#ifdef F_GETOWN_EX
	/* struct f_owner_ex * argument. */
	case F_GETOWN_EX:
	case F_SETOWN_EX:
		dw_check_access(arg3, sizeof(struct f_owner_ex));
		return real(fd, cmd, dw_unprotect(arg3));
#endif

	default:
		return real(fd, cmd, dw_unprotect(arg3));
	}
}

int fcntl64(int fd, int cmd, ...)
{
	sin();
	va_list arg;
	va_start(arg, cmd);
	void *arg3 = va_arg(arg, void *);
	va_end(arg);
	int ret = dw_fcntl_dispatch(fd, cmd, arg3, sizeof(struct flock64), libc_fcntl64);
	sout();
	return ret;
}

int fcntl(int fd, int cmd, ...)
{
	sin();
	va_list arg;
	va_start(arg, cmd);
	void *arg3 = va_arg(arg, void *);
	va_end(arg);
	int ret = dw_fcntl_dispatch(fd, cmd, arg3, sizeof(struct flock), libc_fcntl ? libc_fcntl : libc_fcntl64);
	sout();
	return ret;
}
ssize_t read(int fd, void *buf, size_t count) { sin(); dw_check_access(buf, count); ssize_t ret = libc_read(fd, dw_unprotect(buf), count); sout(); return ret; }
ssize_t write(int fd, const void *buf, size_t count) { sin(); dw_check_access(buf, count); ssize_t ret = libc_write(fd, (const void *)dw_unprotect(buf), count); sout(); return ret; }

/*
 * Fortified (_FORTIFY_SOURCE) variants of the buffer-writing I/O functions.
 * The trailing buflen is the compiler-known object size; we untaint the
 * destination buffer exactly as the unfortified wrappers do and fall back to
 * the plain libc entry point when the _chk symbol is unavailable.
 */
ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen) { sin(); dw_check_access(buf, nbytes); void *nbuf = dw_unprotect(buf); ssize_t ret = libc_read_chk ? libc_read_chk(fd, nbuf, nbytes, buflen) : libc_read(fd, nbuf, nbytes); sout(); return ret; }
ssize_t __pread_chk(int fd, void *buf, size_t nbytes, off_t offset, size_t buflen) { sin(); dw_check_access(buf, nbytes); void *nbuf = dw_unprotect(buf); ssize_t ret = libc_pread_chk ? libc_pread_chk(fd, nbuf, nbytes, offset, buflen) : libc_pread(fd, nbuf, nbytes, offset); sout(); return ret; }
ssize_t __pread64_chk(int fd, void *buf, size_t nbytes, off64_t offset, size_t buflen) { sin(); dw_check_access(buf, nbytes); void *nbuf = dw_unprotect(buf); ssize_t ret = libc_pread64_chk ? libc_pread64_chk(fd, nbuf, nbytes, offset, buflen) : (libc_pread64 ? libc_pread64(fd, nbuf, nbytes, offset) : libc_pread(fd, nbuf, nbytes, (off_t)offset)); sout(); return ret; }
ssize_t __readlink_chk(const char *path, char *buf, size_t len, size_t buflen) { sin(); char *npath = dw_unprotect((void *)path); dw_check_string(path, npath); dw_check_access(buf, len); char *nbuf = dw_unprotect(buf); ssize_t ret = libc_readlink_chk ? libc_readlink_chk(npath, nbuf, len, buflen) : libc_readlink(npath, nbuf, len); sout(); return ret; }
ssize_t __readlinkat_chk(int dirfd, const char *path, char *buf, size_t len, size_t buflen) { sin(); char *npath = dw_unprotect((void *)path); dw_check_string(path, npath); dw_check_access(buf, len); char *nbuf = dw_unprotect(buf); ssize_t ret = libc_readlinkat_chk ? libc_readlinkat_chk(dirfd, npath, nbuf, len, buflen) : libc_readlinkat(dirfd, npath, nbuf, len); sout(); return ret; }
size_t __fread_chk(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *stream) { sin(); dw_check_access(ptr, size * n); void *nptr = dw_unprotect(ptr); size_t ret = libc_fread_chk ? libc_fread_chk(nptr, ptrlen, size, n, stream) : libc_fread(nptr, size, n, stream); sout(); return ret; }
size_t __fread_unlocked_chk(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *stream) { sin(); dw_check_access(ptr, size * n); void *nptr = dw_unprotect(ptr); size_t ret = libc_fread_unlocked_chk ? libc_fread_unlocked_chk(nptr, ptrlen, size, n, stream) : (libc_fread_unlocked ? libc_fread_unlocked(nptr, size, n, stream) : libc_fread(nptr, size, n, stream)); sout(); return ret; }
char *__fgets_chk(char *s, size_t size, int n, FILE *stream) { sin(); dw_check_access(s, size); char *ns = dw_unprotect(s); char *ret = libc_fgets_chk ? libc_fgets_chk(ns, size, n, stream) : libc_fgets(ns, n, stream); sout(); return ret == ns ? s : ret; }
char *__fgets_unlocked_chk(char *s, size_t size, int n, FILE *stream) { sin(); dw_check_access(s, size); char *ns = dw_unprotect(s); char *ret = libc_fgets_unlocked_chk ? libc_fgets_unlocked_chk(ns, size, n, stream) : (libc_fgets_unlocked ? libc_fgets_unlocked(ns, n, stream) : libc_fgets(ns, n, stream)); sout(); return ret == ns ? s : ret; }
char *__getcwd_chk(char *buf, size_t size, size_t buflen) { sin(); char *nbuf = dw_unprotect(buf); dw_check_access(buf, size); char *ret = libc_getcwd_chk ? libc_getcwd_chk(nbuf, size, buflen) : libc_getcwd(nbuf, size); sout(); return ret == nbuf ? buf : ret; }
int statfs(const char *path, struct statfs *buf) { sin(); char *npath = dw_unprotect((void *)path); dw_check_string(path, npath); dw_check_access((void *)buf, sizeof(struct statfs)); int ret = libc_statfs(npath, (struct statfs *)dw_unprotect((void *)buf)); sout(); return ret; }
int fstatfs(int fd, struct statfs *buf) { sin(); dw_check_access((void *)buf, sizeof(struct statfs)); int ret = libc_fstatfs(fd, (struct statfs *)dw_unprotect((void *)buf)); sout(); return ret; }
ssize_t getdents64(int fd, void *dirp, size_t count) { sin(); dw_check_access(dirp, count); ssize_t ret = libc_getdents64(fd, dw_unprotect(dirp), count); sout(); return ret; }
DIR *opendir(const char *name) { sin(); char *nname = dw_unprotect((void *)name); dw_check_string(name, nname); DIR *ret = libc_opendir(nname); sout(); return ret; }
int bcmp(const void *s1, const void *s2, size_t n) { sin(); dw_check_access(s1, n); dw_check_access(s2, n); int ret = libc_bcmp((const void *)dw_unprotect(s1), (const void *)dw_unprotect(s2), n); sout(); return ret; }
void bcopy(const void *src, void *dest, size_t n) { sin(); dw_check_access(src, n); dw_check_access(dest, n); libc_bcopy((const void *)dw_unprotect(src), (void *)dw_unprotect(dest), n); sout(); }
void bzero(void *s, size_t n) { sin(); dw_check_access(s, n); libc_bzero((void *)dw_unprotect(s), n); sout(); }

void *memccpy(void *dest, const void *src, int c, size_t n) { sin(); dw_check_access(dest, n); dw_check_access(src, n); void *ret = libc_memccpy((void *) dw_unprotect(dest), (const void *) dw_unprotect(src), c, n); sout(); if (ret == NULL) return ret; return (void *) dw_reprotect(ret, dest); }
void *memchr(const void *s, int c, size_t n) { sin(); dw_check_access(s, n); void *ret = libc_memchr((const void *) dw_unprotect(s), c, n); sout(); if (ret == NULL) return ret; return (void *) dw_reprotect(ret, s); }
int memcmp(const void *s1, const void *s2, size_t n) { sin(); dw_check_access(s1, n); dw_check_access(s2, n); int ret = libc_memcmp((const void *)dw_unprotect(s1), (const void *)dw_unprotect(s2), n); sout(); return ret; }
void *memcpy(void *dest, const void *src, size_t n) { sin(); dw_check_access(dest, n); dw_check_access(src, n); libc_memcpy((void *)dw_unprotect(dest), (const void *)dw_unprotect(src), n); sout(); return dest; }
void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen) { sin(); dw_check_access(dest, destlen); dw_check_access(src, len); libc_memcpy_chk((void *)dw_unprotect(dest), (const void *)dw_unprotect(src), len, destlen);sout(); return dest; }
// void *memfrob(void *s, size_t n) { sin(); return libc_memfrob(void *s, size_t n); }
void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) { sin(); dw_check_access(haystack, haystacklen); dw_check_access(needle, needlelen); void *ret = libc_memmem((const void *) dw_unprotect(haystack), haystacklen, (const void *) dw_unprotect(needle), needlelen); sout(); if (ret == NULL) return ret; return (void *) dw_reprotect(ret, haystack); }

void *memmove(void *dest, const void *src, size_t n) { sin(); dw_check_access(dest, n); dw_check_access(src, n); libc_memmove((void *)dw_unprotect(dest), (void *)dw_unprotect(src), n); sout(); return dest; }
void *__memmove_chk(void *dest, const void *src, size_t len, size_t destlen) { sin(); dw_check_access(dest, destlen); dw_check_access(src, len); void *ret = libc_memmove_chk(dw_unprotect(dest), dw_unprotect(src), len, destlen); sout(); return dw_reprotect(ret, dest); }
void *mempcpy(void *restrict dest, const void *restrict src, size_t n) { sin(); dw_check_access(dest, n); dw_check_access(src, n); void* ret = libc_mempcpy(dw_unprotect(dest), (void *)dw_unprotect(src), n); sout(); return dw_reprotect(ret, dest); }
void *memset(void *s, int c, size_t n) { sin(); dw_check_access(s, n); libc_memset((void *)dw_unprotect(s), c, n); sout(); return s; }
void *__memset_chk(void *s, int c, size_t n, size_t destlen) { sin(); dw_check_access(s, destlen); void *ret = libc_memset_chk(dw_unprotect(s), c, n, destlen); sout(); return dw_reprotect(ret, s); }
/*
 * Saturating size_t arithmetic for computing semantic access ranges. A byte
 * count that overflows size_t cannot fit any allocation; saturating to
 * SIZE_MAX makes the subsequent dw_check_access() report the range as out of
 * bounds instead of wrapping around to a small (and wrong) value.
 */
static inline size_t sat_add(size_t a, size_t b) { size_t r; return __builtin_add_overflow(a, b, &r) ? SIZE_MAX : r; }
static inline size_t sat_mul(size_t a, size_t b) { size_t r; return __builtin_mul_overflow(a, b, &r) ? SIZE_MAX : r; }

char *strcpy(char *restrict dest, const char *src) { sin(); char *ndest = dw_unprotect((void *)dest); char *nsrc = dw_unprotect((void *)src); size_t len = dw_check_string(src, nsrc) + 1; dw_check_access(dest, len); libc_strcpy(ndest, nsrc); sout(); return dest;}
char *__strcpy_chk(char *dest, const char *src, size_t destlen) { sin(); dw_check_string(src, dw_unprotect(src)); dw_check_access(dest, destlen); char *ret = libc_strcpy_chk(dw_unprotect(dest), dw_unprotect(src), destlen); sout(); return dw_reprotect(ret, dest); }
char *strcat(char *restrict dest, const char *src) { sin(); char *ndest = dw_unprotect((void *)dest); char *nsrc = dw_unprotect((void *)src); size_t dst_len = dw_check_string(dest, ndest); size_t src_len = dw_check_string(src, nsrc); dw_check_access(dest, dst_len + src_len + 1); libc_strcat(ndest, nsrc); sout(); return dest;}
char *__strcat_chk(char *dest, const char *src, size_t destlen) { sin(); dw_check_string(src, dw_unprotect(src)); dw_check_access(dest, destlen); char *ret = libc_strcat_chk(dw_unprotect(dest), dw_unprotect(src), destlen); sout(); return dw_reprotect(ret, dest); }
char *strncat(char *restrict dest, const char *restrict src, size_t n) { sin(); char *ndest = dw_unprotect((void *)dest); char *nsrc = dw_unprotect((void *)src); size_t dst_len = dw_check_string(dest, ndest); size_t copy_len = dw_checked_strnlen(src, nsrc, n); dw_check_access(dest, sat_add(sat_add(dst_len, copy_len), 1)); char *ret = libc_strncat(ndest, nsrc, n); sout(); return (char *) dw_reprotect(ret, dest); }
char *__strncat_chk(char *dest, const char *src, size_t n, size_t destlen) { sin(); dw_checked_strnlen(src, dw_unprotect(src), n); dw_check_access(dest, destlen); char *ret = libc_strncat_chk(dw_unprotect(dest), dw_unprotect(src), n, destlen); sout(); return dw_reprotect(ret, dest); }
char *strncpy(char *restrict dest, const char *restrict src, size_t n) { sin(); char *nsrc = dw_unprotect((void *)src); dw_checked_strnlen(src, nsrc, n); dw_check_access(dest, n); libc_strncpy(dw_unprotect(dest), nsrc, n); sout(); return dest; }
char *__strncpy_chk(char *dest, const char *src, size_t n, size_t destlen) { sin(); dw_checked_strnlen(src, dw_unprotect(src), n); dw_check_access(dest, destlen); char *ret = libc_strncpy_chk(dw_unprotect(dest), dw_unprotect(src), n, destlen);sout(); return dw_reprotect(ret, dest); }
size_t strnlen(const char *s, size_t maxlen) { sin(); char *ns = (char *) dw_unprotect((void *) s); size_t len = dw_checked_strnlen(s, ns, maxlen); sout(); return len; }
size_t strlcpy(char *restrict dest, const char *restrict src, size_t size) { sin(); char *ndest = dw_unprotect((void *)dest); char *nsrc = dw_unprotect((void *)src); size_t src_len = dw_check_string(src, nsrc); dw_check_access(dest, size); size_t to_copy = 0; if (size != 0) { to_copy = src_len >= size ? size - 1 : src_len; if (to_copy > 0) libc_memcpy(ndest, nsrc, to_copy); ndest[to_copy] = '\0'; } sout(); return src_len; }
size_t strlcat(char *restrict dest, const char *restrict src, size_t size) { sin(); char *ndest = dw_unprotect((void *)dest); char *nsrc = dw_unprotect((void *)src); size_t src_len = dw_check_string(src, nsrc); dw_check_access(dest, size); char *d = ndest; const char *s = nsrc; size_t n = size; size_t dlen; while (n != 0 && *d != '\0') { d++; n--; } dlen = (size_t)(d - ndest); n = size - dlen; if (n == 0) { sout(); return dlen + src_len; } while (*s != '\0') { if (n != 1) { *d++ = *s; n--; } s++; } *d = '\0'; sout(); return dlen + src_len; }
size_t strspn(const char *str1, const char *str2) { sin(); char *ns = dw_unprotect((void *)str1); char *nstr2 = dw_unprotect((void *)str2); dw_check_string(str1, ns); dw_check_string(str2, nstr2); size_t ret = libc_strspn(ns, nstr2); sout(); return ret; }
size_t strcspn(const char *str1, const char *str2) { sin(); char *ns = dw_unprotect((void *)str1); char *nstr2 = dw_unprotect((void *)str2); dw_check_string(str1, ns); dw_check_string(str2, nstr2); size_t ret = libc_strcspn(ns, nstr2); sout(); return ret; }
char *strstr(const char *str1, const char *str2) { sin(); char *nstr1 = dw_unprotect((void *)str1); char *nstr2 = dw_unprotect((void *)str2); dw_check_string(str1, nstr1); dw_check_string(str2, nstr2); char *ret = libc_strstr(nstr1, nstr2); sout(); if (ret == NULL) return ret; return (char *) dw_reprotect(ret, str1); }
/*
 * Collation and pattern matching read both strings in full. glibc runs its
 * vector strcmp and strnlen from inside them, so without these wrappers the
 * vector loads on the caller's pointers were checked against short objects.
 */
int strcoll(const char *s1, const char *s2) { sin(); char *ns1 = dw_unprotect((void *)s1); char *ns2 = dw_unprotect((void *)s2); dw_check_string(s1, ns1); dw_check_string(s2, ns2); int ret = libc_strcoll(ns1, ns2); sout(); return ret; }
int strcoll_l(const char *s1, const char *s2, locale_t loc) { sin(); char *ns1 = dw_unprotect((void *)s1); char *ns2 = dw_unprotect((void *)s2); dw_check_string(s1, ns1); dw_check_string(s2, ns2); int ret = libc_strcoll_l(ns1, ns2, loc); sout(); return ret; }
/* The glibc-internal name, which libstdc++ (std::collate) calls. */
int __strcoll_l(const char *s1, const char *s2, locale_t loc) { sin(); char *ns1 = dw_unprotect((void *)s1); char *ns2 = dw_unprotect((void *)s2); dw_check_string(s1, ns1); dw_check_string(s2, ns2); int ret = libc___strcoll_l(ns1, ns2, loc); sout(); return ret; }
int fnmatch(const char *pattern, const char *string, int flags) { sin(); char *npattern = dw_unprotect((void *)pattern); char *nstring = dw_unprotect((void *)string); dw_check_string(pattern, npattern); dw_check_string(string, nstring); int ret = libc_fnmatch(npattern, nstring, flags); sout(); return ret; }

/* Searches that return a pointer into s give it the taint of s. */
char *strchrnul(const char *s, int c) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); char *ret = libc_strchrnul(ns, c); sout(); return (char *)dw_reprotect(ret, s); }
char *strpbrk(const char *s, const char *accept) { sin(); char *ns = dw_unprotect((void *)s); char *naccept = dw_unprotect((void *)accept); dw_check_string(s, ns); dw_check_string(accept, naccept); char *ret = libc_strpbrk(ns, naccept); sout(); return (char *)dw_reprotect(ret, s); }
char *strcasestr(const char *haystack, const char *needle) { sin(); char *nhaystack = dw_unprotect((void *)haystack); char *nneedle = dw_unprotect((void *)needle); dw_check_string(haystack, nhaystack); dw_check_string(needle, nneedle); char *ret = libc_strcasestr(nhaystack, nneedle); sout(); return (char *)dw_reprotect(ret, haystack); }
/* index and rindex are the legacy names of strchr and strrchr. */
char *index(const char *s, int c) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); char *ret = libc_strchr(ns, c); sout(); return (char *)dw_reprotect(ret, s); }
char *rindex(const char *s, int c) { sin(); char *ns = dw_unprotect((void *)s); dw_check_string(s, ns); char *ret = libc_strrchr(ns, c); sout(); return (char *)dw_reprotect(ret, s); }
/* memrchr starts at s[n - 1], so its first read is the far end of the range. */
void *memrchr(const void *s, int c, size_t n) { sin(); if (n != 0) dw_check_access(s, n); void *ret = libc_memrchr(dw_unprotect(s), c, n); sout(); return dw_reprotect(ret, s); }

/*
 * rawmemchr searches for c with neither a length nor a stop at a NUL (c may
 * be nonzero), so a protected s is searched only over the bytes left in its
 * object. When c is not there, the search would go on past the end: report
 * the first byte past it, then go on as libc would.
 */
void *rawmemchr(const void *s, int c)
{
	sin();
	const char *ns = dw_unprotect(s);
	size_t avail;
	void *ret;

	if (!dw_object_avail(s, &avail)) {
		ret = libc_rawmemchr(ns, c);
	} else {
		ret = libc_memchr(ns, c, avail);
		if (ret == NULL) {
			dw_check_access(s, avail + 1);
			ret = libc_rawmemchr(ns + avail, c);
		}
	}
	sout();
	return dw_reprotect(ret, s);
}

/*
 * stpcpy and stpncpy return the end of the copy in dest, which keeps the
 * taint of dest. dest is checked for the bytes written. The fortified
 * variants still call glibc's, which enforce destlen.
 */
char *stpcpy(char *restrict dest, const char *restrict src) { sin(); char *nsrc = dw_unprotect((void *)src); size_t len = dw_check_string(src, nsrc); dw_check_access(dest, len + 1); char *ret = libc_stpcpy(dw_unprotect(dest), nsrc); sout(); return (char *)dw_reprotect(ret, dest); }
char *__stpcpy_chk(char *dest, const char *src, size_t destlen) { sin(); char *nsrc = dw_unprotect((void *)src); size_t len = dw_check_string(src, nsrc); dw_check_access(dest, len + 1); char *ret = libc_stpcpy_chk(dw_unprotect(dest), nsrc, destlen); sout(); return (char *)dw_reprotect(ret, dest); }
char *stpncpy(char *restrict dest, const char *restrict src, size_t n) { sin(); char *nsrc = dw_unprotect((void *)src); dw_checked_strnlen(src, nsrc, n); dw_check_access(dest, n); char *ret = libc_stpncpy(dw_unprotect(dest), nsrc, n); sout(); return (char *)dw_reprotect(ret, dest); }
char *__stpncpy_chk(char *dest, const char *src, size_t n, size_t destlen) { sin(); char *nsrc = dw_unprotect((void *)src); dw_checked_strnlen(src, nsrc, n); dw_check_access(dest, n); char *ret = libc_stpncpy_chk(dw_unprotect(dest), nsrc, n, destlen); sout(); return (char *)dw_reprotect(ret, dest); }

/*
 * strdup and strndup allocate the copy as the caller's malloc() would, so it
 * is protected under the same policy, with the caller of strdup as its
 * allocation site. glibc's own strdup calls malloc from inside libc, which the
 * policy treats as a library allocation and leaves unprotected. The source is
 * checked inside sin()/sout(); the copy is allocated after sout(), where
 * protection is back on.
 */
static char *dw_dup_string(const char *ns, size_t len, void *caller)
{
	char *copy = dw_malloc_caller(len + 1, caller);

	if (copy == NULL)
		return NULL;

	char *ncopy = dw_unprotect(copy);
	libc_memcpy(ncopy, ns, len);
	ncopy[len] = '\0';
	return copy;
}

char *strdup(const char *s)
{
	void *caller = __builtin_return_address(0);

	sin();
	const char *ns = dw_unprotect(s);
	size_t len = dw_check_string(s, ns);
	sout();
	return dw_dup_string(ns, len, caller);
}

char *strndup(const char *s, size_t n)
{
	void *caller = __builtin_return_address(0);

	sin();
	const char *ns = dw_unprotect(s);
	size_t len = dw_checked_strnlen(s, ns, n);
	sout();
	return dw_dup_string(ns, len, caller);
}

wchar_t *wmemmove(wchar_t *dest, const wchar_t *src, size_t n) { sin(); dw_check_access(dest, n * sizeof(wchar_t)); dw_check_access(src, n * sizeof(wchar_t)); libc_wmemmove((wchar_t *)dw_unprotect(dest), (wchar_t *)dw_unprotect(src), n); sout(); return dest; }
wchar_t *wmempcpy(wchar_t *restrict dest, const wchar_t *restrict src, size_t n) { sin(); dw_check_access(dest, n * sizeof(wchar_t)); dw_check_access(src, n * sizeof(wchar_t)); wchar_t *ret = libc_wmempcpy((wchar_t *) dw_unprotect(dest), (wchar_t *) dw_unprotect(src), n); sout(); return (wchar_t *) dw_reprotect(ret, dest); }
wchar_t *wcscpy(wchar_t *restrict dest, const wchar_t *restrict src) { sin(); wchar_t *ndest = (wchar_t *) dw_unprotect((void *) dest); wchar_t *nsrc = (wchar_t *) dw_unprotect((void *) src); size_t bytes = sat_mul(sat_add(libc_wcslen(nsrc), 1), sizeof(wchar_t)); dw_check_access(dest, bytes); dw_check_access(src, bytes); wchar_t *ret = libc_wcscpy(ndest, nsrc); sout(); return (wchar_t *) dw_reprotect(ret, dest); }
wchar_t *__wcscpy_chk(wchar_t *dest, const wchar_t *src, size_t destlen) { sin(); wchar_t *ndest = (wchar_t *) dw_unprotect((void *) dest); wchar_t *nsrc = (wchar_t *) dw_unprotect((void *) src); size_t src_bytes = sat_mul(sat_add(libc_wcslen(nsrc), 1), sizeof(wchar_t)); dw_check_access(dest, sat_mul(destlen, sizeof(wchar_t))); dw_check_access(src, src_bytes); wchar_t *ret = libc_wcscpy_chk ? libc_wcscpy_chk(ndest, nsrc, destlen) : libc_wcscpy(ndest, nsrc); sout(); return (wchar_t *) dw_reprotect(ret, dest); }
size_t wcslen(const wchar_t *s) { sin(); wchar_t *ns = (wchar_t *) dw_unprotect((void *) s); size_t len = libc_wcslen(ns); dw_check_access((void *) s, sat_mul(sat_add(len, 1), sizeof(wchar_t))); sout(); return len; }

/* libintl define macros with same functions' names when optimization is enabled. */
#ifdef gettext
#  undef gettext
#endif
#ifdef dgettext
#  undef dgettext
#endif
#ifdef ngettext
#  undef ngettext
#endif

char *gettext (const char * msgid) { sin(); char *nmsgid = dw_unprotect((void *)msgid); dw_check_string(msgid, nmsgid); char *ret = libc_gettext(nmsgid); sout(); if(ret == nmsgid) return (char *)msgid; else return ret; }
char *dgettext (const char * domainname, const char * msgid) { sin(); char *ndomainname = dw_unprotect((void *)domainname); char *nmsgid = dw_unprotect((void *)msgid); if (ndomainname) dw_check_string(domainname, ndomainname); dw_check_string(msgid, nmsgid); char *ret = libc_dgettext(ndomainname, nmsgid); sout(); if(ret == nmsgid) return (char *)msgid; else return ret; }
char *dcgettext (const char * domainname, const char * msgid, int category) { sin(); char *ndomainname = dw_unprotect((void *)domainname); char *nmsgid = dw_unprotect((void *)msgid); if (ndomainname) dw_check_string(domainname, ndomainname); dw_check_string(msgid, nmsgid); char *ret = __dcgettext (ndomainname, nmsgid, category); sout(); if(ret == nmsgid) return (char *)msgid; else return ret; }
char *ngettext(const char *msgid, const char *msgid_plural, unsigned long int n) { sin(); char *nmsgid = dw_unprotect((void *)msgid); char *nmsgid_plural = dw_unprotect((void *)msgid_plural); dw_check_string(msgid, nmsgid); dw_check_string(msgid_plural, nmsgid_plural); char *ret = libc_ngettext(nmsgid, nmsgid_plural, n); sout(); if(ret == nmsgid) return (char *)msgid; else if(ret == nmsgid_plural) return (char *)msgid_plural; else return ret; }
char *dcngettext(const char *domainname, const char *msgid, const char *msgid_plural, unsigned long int n, int category) { sin(); char *ndomainname = dw_unprotect((void *)domainname); char *nmsgid = dw_unprotect((void *)msgid); char *nmsgid_plural = dw_unprotect((void *)msgid_plural); if (ndomainname) dw_check_string(domainname, ndomainname); dw_check_string(msgid, nmsgid); dw_check_string(msgid_plural, nmsgid_plural); char *ret = libc_dcngettext(ndomainname, nmsgid, nmsgid_plural, n, category); sout(); if(ret == nmsgid) return (char *)msgid; else if(ret == nmsgid_plural) return (char *)msgid_plural; else return ret; }

wchar_t *wmemcpy(wchar_t *restrict dest, const wchar_t *restrict src, size_t n) { sin(); dw_check_access(dest, n * sizeof(wchar_t)); dw_check_access(src, n * sizeof(wchar_t)); libc_wmemcpy((wchar_t *)dw_unprotect(dest), (wchar_t *)dw_unprotect(src), n); sout(); return dest; }
char *setlocale(int category, const char *locale) { sin(); char *nlocale = dw_unprotect((void *)locale); if (nlocale) dw_check_string(locale, nlocale); char *ret = libc_setlocale(category, nlocale); sout(); return ret; }
char *textdomain(const char * domainname) { sin(); char *ndomainname = dw_unprotect((void *)domainname); if (ndomainname) dw_check_string(domainname, ndomainname); char *ret = libc_textdomain(ndomainname); sout(); return ret; }
int execve(const char *pathname, char *const argv[], char *const envp[])
{
	sin();
	char *npathname = dw_unprotect((void *) pathname);
	dw_check_string(pathname, npathname);
	char *const *nargv = (char *const *) dw_unprotect((void *) argv);
	char *const *nenvp = envp ? (char *const *) dw_unprotect((void *) envp) : NULL;
	if (nargv) dw_check_access((void *) argv, arglen(nargv));
	if (nenvp) dw_check_access((void *) envp, arglen(nenvp));
	char **argv_owned, **envp_owned;
	nargv = dw_unprotect_argv(nargv, &argv_owned);
	nenvp = dw_unprotect_argv(nenvp, &envp_owned);
	int ret = libc_execve(npathname, nargv, nenvp);
	free(argv_owned);   /* only reached when exec failed */
	free(envp_owned);
	sout();
	return ret;
}
int execv(const char *pathname, char *const argv[])
{
	sin();
	char *npathname = dw_unprotect((void *) pathname);
	dw_check_string(pathname, npathname);
	char *const *nargv = (char *const *) dw_unprotect((void *) argv);
	if (nargv) dw_check_access((void *) argv, arglen(nargv));
	char **argv_owned;
	nargv = dw_unprotect_argv(nargv, &argv_owned);
	int ret = libc_execv(npathname, nargv);
	free(argv_owned);
	sout();
	return ret;
}
int execvp(const char *file, char *const argv[])
{
	sin();
	char *nfile = (char *) dw_unprotect((void *) file);
	dw_check_string(file, nfile);
	char *const *nargv = (char *const *) dw_unprotect((void *) argv);
	if (nargv) dw_check_access((void *) argv, arglen(nargv));
	char **argv_owned;
	nargv = dw_unprotect_argv(nargv, &argv_owned);
	int ret = libc_execvp(nfile, nargv);
	free(argv_owned);
	sout();
	return ret;
}
int execvpe(const char *file, char *const argv[], char *const envp[])
{
	sin();
	char *nfile = (char *) dw_unprotect((void *) file);
	dw_check_string(file, nfile);
	char *const *nargv = (char *const *) dw_unprotect((void *) argv);
	char *const *nenvp = envp ? (char *const *) dw_unprotect((void *) envp) : NULL;
	if (nargv) dw_check_access((void *) argv, arglen(nargv));
	if (nenvp) dw_check_access((void *) envp, arglen(nenvp));
	char **argv_owned, **envp_owned;
	nargv = dw_unprotect_argv(nargv, &argv_owned);
	nenvp = dw_unprotect_argv(nenvp, &envp_owned);
	int ret = libc_execvpe(nfile, nargv, nenvp);
	free(argv_owned);
	free(envp_owned);
	sout();
	return ret;
}


typedef struct {
	void *(*fn)(void *);
	void *arg;
} thread_start_info;

static void *pthread_start_trampoline(void *p)
{
	thread_start_info *s = p;
	dw_protect_active = true;
	void *(*fn)(void *) = s->fn;
	void *arg = s->arg;
	free(s);
	return fn(arg);
}

int pthread_create(pthread_t *t, const pthread_attr_t *attr, void *(*fn)(void *), void *arg)
{
	sin();

	pthread_t *nthread = (pthread_t *)dw_unprotect((void *)t);
	dw_check_access((void *)t, sizeof(pthread_t));

	const pthread_attr_t *nattr = attr ? (const pthread_attr_t *)dw_unprotect((void *)attr) : NULL;
	if (attr) dw_check_access((void *)attr, sizeof(pthread_attr_t));

	void *narg = arg ? dw_unprotect(arg) : NULL;

	thread_start_info *s = malloc(sizeof(thread_start_info));
	if (!s) {
		sout();
		return ENOMEM;
	}

	s->fn  = (void *(*)(void *))dw_unprotect((void *)fn);
	s->arg = narg;

	/*
	 * Start the patch worker BEFORE the application thread exists. Starting it
	 * afterwards leaves a window in which the new thread is already running and
	 * faulting while patch_w_started is still 0, so it and its creator can both
	 * take dw_patch_entry()'s synchronous fallback and call into libpatch at the
	 * same time -- which libpatch forbids (it serializes nothing itself). The
	 * worker is idempotent and cheap after the first call.
	 */
	dw_patch_worker_start();

	int rc = libc_pthread_create(nthread, nattr, pthread_start_trampoline, s);
	if (rc != 0)
		free(s);
	sout();
	return rc;
}

int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) { sin(); pthread_mutex_t *nmutex = (pthread_mutex_t *)dw_unprotect(mutex); const pthread_mutexattr_t *nattr = attr ? (const pthread_mutexattr_t *)dw_unprotect((void *)attr) : NULL; dw_check_access(nmutex, sizeof(pthread_mutex_t)); if (nattr) dw_check_access((void *)nattr, sizeof(pthread_mutexattr_t)); int ret = libc_pthread_mutex_init(nmutex, nattr); sout(); return ret; }
/*
 * Re-resolve the condition-variable entry points to their *default* symbol
 * version, once, on first use.
 *
 * dlsym(RTLD_NEXT, name) asks for no particular version of a versioned symbol,
 * and glibc may hand back a compatibility version instead of the current
 * default -- which one depends on the order symbols happen to occupy in that
 * build's dynamic table, so identical source silently behaves differently on
 * two machines running the same distribution.
 *
 * For pthread_cond_* that is an ABI change, not a detail. The GLIBC_2.2.5 entry
 * points implement the pre-2.3.2 layout in which a pthread_cond_t is merely a
 * pointer to a separately allocated condvar: __pthread_cond_wait_2_0() reads
 * the first word, heap-allocates a real condvar if it is NULL, and waits on
 * *that*. Since we interpose pthread_cond_wait but not pthread_cond_signal,
 * every condition variable in the process gets split in two -- waiters block on
 * the hidden heap object while signallers post to the original -- and the
 * wakeup is lost for good.
 *
 * That deadlocks MallocSan's own patch queue (the worker sleeps forever on
 * patch_q_cv with a request sitting in the queue, and every faulting thread
 * then piles up behind it on req.done_cv), and it equally breaks any
 * application condition variable, which is the worse half.
 *
 * This has to happen lazily rather than in dw_init_wrappers(): dlvsym() taken
 * from our constructor deadlocks against a dynamic-linker lock, because we
 * interpose the allocator it reaches for while the loader still holds it. By
 * first use the loader is idle and the call is safe. Racing threads may each do
 * the work once; they all compute the same pointers, so that is harmless.
 */
static _Atomic int dw_cond_symver_fixed;

static void dw_fix_cond_symvers(void)
{
	void *p;

	if (atomic_load_explicit(&dw_cond_symver_fixed, memory_order_acquire))
		return;

	if ((p = dlvsym(RTLD_NEXT, "pthread_cond_wait", "GLIBC_2.3.2")) != NULL)
		libc_pthread_cond_wait = p;
	if ((p = dlvsym(RTLD_NEXT, "pthread_cond_broadcast", "GLIBC_2.3.2")) != NULL)
		libc_pthread_cond_broadcast = p;
	if ((p = dlvsym(RTLD_NEXT, "pthread_cond_signal", "GLIBC_2.3.2")) != NULL)
		libc_pthread_cond_signal = p;
	if ((p = dlvsym(RTLD_NEXT, "pthread_cond_init", "GLIBC_2.3.2")) != NULL)
		libc_pthread_cond_init = p;

	atomic_store_explicit(&dw_cond_symver_fixed, 1, memory_order_release);
}

int pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr) { sin(); dw_fix_cond_symvers(); pthread_cond_t *ncond = (pthread_cond_t *)dw_unprotect(cond); const pthread_condattr_t *nattr = attr ? (const pthread_condattr_t *)dw_unprotect((void *)attr) : NULL; dw_check_access(ncond, sizeof(pthread_cond_t)); if (nattr) dw_check_access((void *)nattr, sizeof(pthread_condattr_t)); int ret = libc_pthread_cond_init(ncond, nattr); sout(); return ret; }
int pthread_mutex_lock(pthread_mutex_t *mutex) { sin(); pthread_mutex_t *nmutex = (pthread_mutex_t *)dw_unprotect(mutex); dw_check_access(nmutex, sizeof(pthread_mutex_t)); int ret = libc_pthread_mutex_lock(nmutex); sout(); return ret; }
int pthread_mutex_unlock(pthread_mutex_t *mutex) { sin(); pthread_mutex_t *nmutex = (pthread_mutex_t *)dw_unprotect(mutex); dw_check_access(nmutex, sizeof(pthread_mutex_t)); int ret = libc_pthread_mutex_unlock(nmutex); sout(); return ret; }
int pthread_join(pthread_t thread, void **retval) { sin(); pthread_t nthread = (pthread_t)dw_unprotect((void *)thread); void **nret = retval ? (void **)dw_unprotect(retval) : NULL; if (retval) dw_check_access(retval, sizeof(void *)); int ret = libc_pthread_join(nthread, nret); sout(); return ret; }
int pthread_cond_broadcast(pthread_cond_t *cond) { sin(); dw_fix_cond_symvers(); pthread_cond_t *ncond = (pthread_cond_t *)dw_unprotect(cond); dw_check_access(ncond, sizeof(pthread_cond_t)); int ret = libc_pthread_cond_broadcast(ncond); sout(); return ret; }
int pthread_cond_signal(pthread_cond_t *cond) { sin(); dw_fix_cond_symvers(); pthread_cond_t *ncond = (pthread_cond_t *)dw_unprotect(cond); dw_check_access(ncond, sizeof(pthread_cond_t)); int ret = libc_pthread_cond_signal(ncond); sout(); return ret; }
int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex) { sin(); dw_fix_cond_symvers(); pthread_cond_t *ncond = (pthread_cond_t *)dw_unprotect(cond); pthread_mutex_t *nmutex = (pthread_mutex_t *)dw_unprotect(mutex); dw_check_access(ncond, sizeof(pthread_cond_t)); dw_check_access(nmutex, sizeof(pthread_mutex_t)); int ret = libc_pthread_cond_wait(ncond, nmutex); sout(); return ret; }
