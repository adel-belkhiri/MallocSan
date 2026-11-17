/*
 * Regression test for compound SIB taint with large object-ids.
 *
 * Strength-reduced address arithmetic can split a protected pointer P across
 * both SIB registers so that neither is a plain protected pointer:
 *
 *   index = P                      (protected pointer)
 *   base  = -(scale - 1) * P       (a residue that cancels the scaled taint)
 *   load  [base + index * scale]   == [P]
 *
 * The top 16 bits of the residue are roughly -(scale - 1) * oid modulo 2^16.
 * For scale 2 the MSB is always set, so the residue never looks protected. For
 * scale 4 and 8 the product wraps once the object-id is large enough (from
 * about 10923 for scale 4 and 4681 for scale 8) and the residue looks exactly
 * like a protected pointer. MallocSan used to strip both registers in that
 * case, which made the access refault on a noncanonical address and abort.
 *
 * Usage: compound-sib <scale: 2|4|8|oob> <target_oid>
 *
 * The program keeps target_oid - 1 filler allocations alive so that the target
 * object receives the requested object-id (the OID free list hands out
 * 1, 2, 3, ... in order). It then loads a known value through the compound
 * address three times: the first call exercises the fault path, the following
 * ones the installed probe (or the single-step fallback, see below).
 *
 * "oob" uses the scale-4 shape with a displacement past the end of the object;
 * the access must be reported as out-of-bounds.
 *
 * Build with -DCSIB_NO_SYMBOL_INFO to omit the ELF type/size of the assembly
 * functions. libpatch then cannot resolve the faulting instruction's function,
 * the patch fails and MallocSan services the access on its single-step path,
 * so both handling paths can be covered.
 *
 * See tests/compound-sib-check.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGIC 0x5a5a1234u

#ifdef CSIB_NO_SYMBOL_INFO
#define CSIB_BEGIN(name) ".globl " #name "\n" #name ":\n"
#define CSIB_END(name)   "  ret\n"
#else
#define CSIB_BEGIN(name) ".globl " #name "\n .type " #name ",@function\n" #name ":\n"
#define CSIB_END(name)   "  ret\n .size " #name ",.-" #name "\n"
#endif

/*
 * Each function receives P (protected) in rdi. The base (rax) and index (rsi)
 * registers are only read by the faulting instruction; the loaded value goes
 * through edx so that the base must be restored after the access.
 */
__asm__(
	".text\n"
	CSIB_BEGIN(csib2)
	"  mov %rdi, %rsi\n"                    /* index = P             */
	"  mov %rdi, %rax\n"
	"  neg %rax\n"                          /* base  = -1 * P        */
	"  mov (%rax,%rsi,2), %edx\n"           /* EA = -P + 2P = P      */
	"  mov %edx, %eax\n"
	CSIB_END(csib2)

	CSIB_BEGIN(csib4)
	"  mov %rdi, %rsi\n"
	"  lea (%rdi,%rdi,2), %rax\n"           /* 3P                    */
	"  neg %rax\n"                          /* base  = -3 * P        */
	"  mov (%rax,%rsi,4), %edx\n"           /* EA = -3P + 4P = P     */
	"  mov %edx, %eax\n"
	CSIB_END(csib4)

	CSIB_BEGIN(csib8)
	"  mov %rdi, %rsi\n"
	"  lea (,%rdi,8), %rax\n"               /* 8P                    */
	"  sub %rdi, %rax\n"                    /* 7P                    */
	"  neg %rax\n"                          /* base  = -7 * P        */
	"  mov (%rax,%rsi,8), %edx\n"           /* EA = -7P + 8P = P     */
	"  mov %edx, %eax\n"
	CSIB_END(csib8)

	CSIB_BEGIN(csib4oob)
	"  mov %rdi, %rsi\n"
	"  lea (%rdi,%rdi,2), %rax\n"
	"  neg %rax\n"
	"  mov 0x100(%rax,%rsi,4), %edx\n"      /* EA = P + 0x100: past the object */
	"  mov %edx, %eax\n"
	CSIB_END(csib4oob)
);

extern uint32_t csib2(void *p), csib4(void *p), csib8(void *p), csib4oob(void *p);

#define OBJECT_SIZE 64

/* Same rule as dw_is_protected() in src/dw-protect.h. */
static int looks_protected(uintptr_t v)
{
	return !(v >> 63) && (v >> 48) != 0;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <2|4|8|oob> <target_oid>\n", argv[0]);
		return 2;
	}

	uint32_t (*fn)(void *);
	unsigned scale;
	int oob = 0;

	if (!strcmp(argv[1], "2")) {
		fn = csib2; scale = 2;
	} else if (!strcmp(argv[1], "4")) {
		fn = csib4; scale = 4;
	} else if (!strcmp(argv[1], "8")) {
		fn = csib8; scale = 8;
	} else if (!strcmp(argv[1], "oob")) {
		fn = csib4oob; scale = 4; oob = 1;
	} else {
		fprintf(stderr, "invalid scale '%s'\n", argv[1]);
		return 2;
	}

	long target_oid = atol(argv[2]);

	/* Fillers stay allocated on purpose: they hold the lower object-ids. */
	for (long i = 1; i < target_oid; i++) {
		if (!malloc(16)) {
			fprintf(stderr, "filler allocation failed\n");
			return 2;
		}
	}

	uint32_t *p = malloc(OBJECT_SIZE);
	if (!p) {
		fprintf(stderr, "allocation failed\n");
		return 2;
	}
	p[0] = MAGIC;

	uintptr_t P = (uintptr_t)p;
	uintptr_t base = (uintptr_t)0 - (scale - 1) * P;

	printf("scale=%u oid=%lu residue_looks_protected=%d\n", scale,
	       (unsigned long)(P >> 48), looks_protected(base));
	fflush(stdout);

	int bad = 0;
	for (int k = 0; k < 3; k++) {
		uint32_t v = fn(p);

		if (!oob && v != MAGIC) {
			printf("call %d: loaded %#x, expected %#x\n", k, v, MAGIC);
			bad = 1;
		}
	}

	puts(bad ? "RESULT: WRONG" : "RESULT: OK");
	return bad;
}
