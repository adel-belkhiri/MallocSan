#!/usr/bin/env bash
#
# Regression check for compound SIB taint with large object-ids
# (tests/compound-sib.c).
#
# A compound access splits a protected pointer across the base and the index
# register. For scale 4 and 8 the base residue looks like a protected pointer
# once the object-id is large enough; MallocSan must still treat it as a
# residue, on both the probe path and the single-step path.
#
#   1. Every in-bounds case must finish with rc 0 and load the right value,
#      without the "Both index and base tainted" misclassification warning.
#   2. The cases marked "residue" must really exercise the condition: the
#      program reports that the base residue looks protected for the
#      object-id it obtained.
#   3. Each binary must take the intended path: the build without ELF symbol
#      information falls back to single-step, the regular build does not.
#   4. A compound access past the end of the object must still be reported.
#
# Usage (from the repo root):
#   tests/compound-sib-check.sh
#
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2

SO="$ROOT/build/src/.libs/libmallocsan.so"
OUT="${TMPDIR:-/tmp}"
BIN_PROBE="$OUT/compound-sib"
BIN_STEP="$OUT/compound-sib-step"
OOB_MARKER="Out-of-bounds access detected"
STEP_MARKER="falling back to single-step"
MISREAD_MARKER="Both index and base tainted"

if [ ! -f "$SO" ]; then
	echo "SKIP: $SO not built (run make -C build first)"
	exit 2
fi

gcc -O0 -Wall -Wextra -I"$ROOT/src" -rdynamic "$ROOT/tests/compound-sib.c" -o "$BIN_PROBE" &&
gcc -O0 -Wall -Wextra -I"$ROOT/src" -DCSIB_NO_SYMBOL_INFO "$ROOT/tests/compound-sib.c" -o "$BIN_STEP" || {
	echo "FAIL: could not build the test"; exit 1; }

fail=0

run() { # <binary> <scale> <oid> <log>
	env LD_LIBRARY_PATH="$ROOT/external/libolx/lib:$ROOT/external/libpatch/src/lib" \
	    LD_PRELOAD="$SO" \
	    DW_MIN_SIZE=1 DW_LOG_LEVEL=1 DW_SHOW_BANNER=0 \
	    "$1" "$2" "$3" >"$4" 2>&1
}

# Sets case_bad (the caller's per-case flag) on a mismatch.
check_path() { # <path: probe|step> <log> <label>
	local stepped=0
	grep -q "$STEP_MARKER" "$2" && stepped=1

	if [ "$1" = step ] && [ "$stepped" -eq 0 ]; then
		echo "FAIL: $3 did not take the single-step path (log: $2)"
		case_bad=1
	elif [ "$1" = probe ] && [ "$stepped" -eq 1 ]; then
		echo "FAIL: $3 fell back to single-step instead of a probe (log: $2)"
		case_bad=1
	fi
}

# <path: probe|step> <scale> <oid> <residue_looks_protected: 0|1>
run_case() {
	local path="$1" scale="$2" oid="$3" residue="$4"
	local bin="$BIN_PROBE"
	[ "$path" = step ] && bin="$BIN_STEP"
	local label="$path scale=$scale oid=$oid"
	local log="$OUT/compound-sib-$path-$scale-$oid.log"

	run "$bin" "$scale" "$oid" "$log"
	local rc=$?
	local case_bad=0

	# The program must have obtained the requested object-id, and the residue
	# must look the way this case is meant to exercise.
	if ! grep -q "^scale=$scale oid=$oid residue_looks_protected=$residue\$" "$log"; then
		echo "FAIL: $label did not set up the expected condition:" \
		     "$(grep '^scale=' "$log" || echo 'no header line') (log: $log)"
		case_bad=1
	fi

	if [ "$rc" -ne 0 ] || ! grep -q "^RESULT: OK\$" "$log"; then
		echo "FAIL: $label did not load the right value (rc=$rc, log: $log)"
		case_bad=1
	fi

	if grep -q "$MISREAD_MARKER" "$log"; then
		echo "FAIL: $label classified the base residue as a protected pointer (log: $log)"
		case_bad=1
	fi

	if grep -q "$OOB_MARKER" "$log"; then
		echo "FAIL: $label reported an out-of-bounds access for an in-bounds load (log: $log)"
		case_bad=1
	fi

	check_path "$path" "$log" "$label"

	if [ "$case_bad" -eq 0 ]; then
		echo "PASS: $label (residue_looks_protected=$residue)"
	else
		fail=1
	fi
}

# <path: probe|step> <oid>
run_oob_case() {
	local path="$1" oid="$2"
	local bin="$BIN_PROBE"
	[ "$path" = step ] && bin="$BIN_STEP"
	local label="$path oob oid=$oid"
	local log="$OUT/compound-sib-$path-oob-$oid.log"
	local case_bad=0

	# The exit status is not checked: the report may be fatal or a warning.
	run "$bin" oob "$oid" "$log"

	if ! grep -q "$OOB_MARKER" "$log"; then
		echo "FAIL: $label expected an out-of-bounds report, got none (log: $log)"
		case_bad=1
	fi

	check_path "$path" "$log" "$label"

	if [ "$case_bad" -eq 0 ]; then
		echo "PASS: $label reported the out-of-bounds access"
	else
		fail=1
	fi
}

for path in probe step; do
	# Scale 2: the residue never looks protected, up to the largest object-id.
	run_case "$path" 2 100 0
	run_case "$path" 2 40000 0
	run_case "$path" 2 65535 0

	# Scale 4: the residue looks protected once 3 * oid wraps past 0x10000.
	run_case "$path" 4 100 0
	run_case "$path" 4 24000 1
	run_case "$path" 4 40000 1

	# Scale 8: the residue looks protected once 7 * oid wraps past 0x10000.
	run_case "$path" 8 100 0
	run_case "$path" 8 10000 1
	run_case "$path" 8 18000 1

	# A compound access past the object must still be reported.
	run_oob_case "$path" 100
	run_oob_case "$path" 40000
done

echo "----"
if [ "$fail" -ne 0 ]; then
	echo "OVERALL: FAIL"
else
	echo "OVERALL: PASS"
fi
exit "$fail"
