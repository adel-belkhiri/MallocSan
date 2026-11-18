#!/usr/bin/env bash
#
# Regression check for the semantic string wrappers (tests/wrap-string-oob.c):
#
#   1. strncat-fit / wcscpy-fit: exact-fit operations on protected heap
#      buffers must run to completion (exit 0) with NO out-of-bounds report.
#      Without the wrappers, glibc's SIMD implementations touch aligned
#      blocks slightly outside the logical string range and MallocSan reports
#      false positives against correctly sized allocations.
#   2. strncat-oob / wcscpy-oob: a destination one byte / one wchar_t too
#      small must still be reported (the wrappers check the API-level range,
#      they do not suppress genuine overflows).
#   3. strn-unterminated: the n-limited wrappers (strncmp, strncasecmp,
#      strncpy, __strncpy_chk, __strncat_chk) must accept a source with no
#      NUL within n bytes that ends right before an inaccessible page, without
#      scanning past n and faulting.
#   4. strncpy-oob: a source read past its protected object must still be
#      reported once the scan is limited to n bytes.
#   5. Protected strings are scanned within their object: exactly terminated
#      strings, comparisons that differ before an object ends, and n = 0
#      calls run clean; a missing NUL is reported as an overflow of exactly
#      1 byte (the first byte past the object), before the scan leaves it;
#      a freed object is reported as a stale pointer instead of faulting.
#   6. Collation, matching, search and stpcpy wrappers (strcoll, fnmatch,
#      strchrnul, rawmemchr, stpcpy, ...): short exact protected strings run
#      clean with tainted return pointers, unprotected ones pass through, a
#      missing NUL or byte is reported as a 1-byte overflow, and the
#      fortified stpcpy variants still enforce destlen.
#   7. strdup/strndup: copies are distinct protected objects allocated with
#      the caller of strdup as site, sources are checked like strings, and
#      a write past a copy is reported.
#
# A "yes" case passes when the log contains the given pattern (by default
# the out-of-bounds marker); the program may abort or go on after it,
# depending on the report level. Logging runs at WARNING level so that
# out-of-bounds reports show whether they are logged as warnings or errors.
# A case exiting 77 is skipped.
#
# Usage (from the repo root):
#   tests/wrap-string-oob-check.sh
#
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2

SO="$ROOT/build/src/.libs/libmallocsan.so"
BIN="${TMPDIR:-/tmp}/wrap-string-oob"
MARKER="Out-of-bounds access detected"
STALE="Access through a freed or invalid pointer"
IN_WRAPPER="Signal received while within wrappers"
BY_ONE="overflows allocation by 1 bytes"

if [ ! -f "$SO" ]; then
	echo "SKIP: $SO not built (run make -C build first)"
	exit 2
fi

# -fno-builtin keeps the compiler from expanding the string calls inline and
# -D_FORTIFY_SOURCE=0 from redirecting them to the __*_chk variants (Ubuntu
# enables fortify by default at -O2): the plain strncat/wcscpy wrappers under
# test must be the ones reached, as in unfortified -O0 builds (e.g. Juliet).
gcc -O2 -Wall -Wextra -fno-builtin -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
    "$ROOT/tests/wrap-string-oob.c" -o "$BIN" || {
	echo "FAIL: could not build the test"; exit 1; }

fail=0

run_case() { # <mode> <expect_marker: yes|no> [pattern]
	local mode="$1" expect_marker="$2" pattern="${3:-$MARKER}"
	local log="${TMPDIR:-/tmp}/wrap-string-oob-$mode.log"

	env LD_LIBRARY_PATH="$ROOT/external/libolx/lib:$ROOT/external/libpatch/src/lib" \
	    LD_PRELOAD="$SO" \
	    DW_MIN_SIZE=1 DW_LOG_LEVEL=1 DW_SHOW_BANNER=0 LIBC_FATAL_STDERR_=1 \
	    "$BIN" "$mode" 1>/dev/null 2>"$log"
	local rc=$?

	if [ "$rc" -eq 77 ]; then
		echo "SKIP: $mode (memory layout could not be arranged)"
		return
	fi

	local has_marker=0
	if [ "$expect_marker" = yes ]; then
		grep -qF -- "$pattern" "$log" && has_marker=1
	else
		grep -qE "$MARKER|$STALE|$IN_WRAPPER" "$log" && has_marker=1
	fi

	if [ "$expect_marker" = yes ]; then
		if [ "$has_marker" -eq 1 ]; then
			echo "PASS: $mode reported: $pattern"
		else
			echo "FAIL: $mode expected a report with \"$pattern\", got none (rc=$rc, log: $log)"
			fail=1
		fi
	else
		if [ "$has_marker" -eq 0 ] && [ "$rc" -eq 0 ]; then
			echo "PASS: $mode clean (rc=0, no report)"
		else
			echo "FAIL: $mode expected a clean run, rc=$rc marker=$has_marker (log: $log)"
			fail=1
		fi
	fi
}

run_case strncat-fit no
run_case strncat-oob yes
run_case wcscpy-fit  no
run_case wcscpy-oob  yes
run_case strn-unterminated no
run_case strncpy-oob       yes "$BY_ONE"
run_case string-fit        no
run_case compare-mismatch  no
run_case zero-length       no
run_case strlen-oob        yes "$BY_ONE"
run_case end-pointer       yes "$BY_ONE"
run_case past-end          yes
run_case strncmp-oob       yes "$BY_ONE"
run_case use-after-free    yes "$STALE"
run_case guard-page        yes "$BY_ONE"
run_case more-fit          no
run_case more-untagged     no
run_case strcoll-oob       yes "$BY_ONE"
run_case fnmatch-oob       yes "$BY_ONE"
run_case rawmemchr-oob     yes "$BY_ONE"
run_case memrchr-oob       yes "$BY_ONE"
run_case stpcpy-oob        yes "$BY_ONE"
run_case stpcpy-chk        yes "buffer overflow detected"
run_case stpncpy-chk       yes "buffer overflow detected"
run_case dup-fit           no
run_case dup-untagged      no
run_case strdup-oob        yes "$BY_ONE"
run_case strndup-oob       yes "$BY_ONE"
run_case dup-copy-oob      yes "$BY_ONE"
run_case dup-copy-oob      yes "site   = (dup_copy_overflow+"

exit $fail
