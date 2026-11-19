#define _GNU_SOURCE

#include <fcntl.h>
#include <limits.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/user.h>
#include <ucontext.h>

#include <capstone/capstone.h> /* CS_AC_* */
#include <libpatch/tools.h>

#include "attributes.h"
#include "dw-cpuid.h"
#include "dw-disassembly.h"
#include "dw-exec-policy.h"
#include "dw-log.h"
#include "dw-patch.h"
#include "dw-protect.h"
#include "dw-protect-guard.h"
#include "dw-registers.h"
#include "dw-wrap-glibc.h"

_Atomic int dw_fully_initialized = 0;

/*
 * Guard-page allocation mode (see dw-protect-guard.c). Disabled by default.
 * guard_enabled mirrors the backend's state so the malloc/free/realloc/signal
 * hooks gate on a local bool with no cross-TU call on the common path. Defined
 * here (ahead of signal_protected) so the signal handler can read it.
 */
static bool guard_enabled = false;

/* Number of instructions accessing tainted pointers that we can track. */
static size_t nb_insn_olx_entries = 30000;

/*
 * In the current version, we will only use PATCH_JUMP and fall back to PATCH_TRAP only when
 * libpatch cannot generate a jump-based solution for a given patch site.
 *
 * This should let us debug two aspects. The first is libc wrappers to insure
 * that no tainted pointers leak to system calls. A trace of system calls with
 * arguments and a stack dump can let us check if a tainted pointer is passed as
 * argument and by which call path. The second aspect is the untainting /
 * retainting of pointers. We know that we currently do not handle vector
 * indirect access instructions such as VPGATHERQQ ymm11, qword ptr [ymm9],
 * ymm10
 */

enum dw_strategies dw_strategy = DW_PATCH_JUMP;

static instruction_table *insn_table;

struct trampoline_gpr_frame {
	uint64_t r15;
	uint64_t r14;
	uint64_t r13;
	uint64_t r12;
	uint64_t r11;
	uint64_t r10;
	uint64_t r9;
	uint64_t r8;
	uint64_t rbp;
	uint64_t rdi;
	uint64_t rsi;
	uint64_t rdx;
	uint64_t rcx;
	uint64_t rbx;
	uint64_t rax;
	uint64_t rflags;
};

struct trampoline_context {
	uintptr_t fault_rip;
	void *fault_context;
	greg_t fault_gregs[NGREG];
	int sig;
	bool has_siginfo;
	siginfo_t siginfo;
};

static __thread struct trampoline_context tramp_ctx __attribute__((tls_model("initial-exec")));

static bool forward_to_saved_handler(int sig, siginfo_t *info, void *uctx);

#define DW_EFLAGS_TF (1ULL << 8)
#define DW_STEP_MAX_REGS 8

struct step_reg {
	int ucontext_index;
	/* Normally the object-id taint to reapply after the step. For a
	 * restore_exact entry this holds the verbatim value to write back. */
	uintptr_t taint;
	bool should_reprotect;
	/* Compound-taint base: set the register to `taint` verbatim after the
	 * step instead of deriving a taint via dw_reprotect(). */
	bool restore_exact;
};

struct step_state {
	bool active;
	uintptr_t fault_rip;
	bool repeat_insn;
	/* Entry being stepped; consulted by the trap handler for the exact
	 * post-execution extent check of conditional REP scans. */
	const struct insn_entry *entry;
	size_t nb_regs;
	struct step_reg regs[DW_STEP_MAX_REGS];

	/*
	 * NOTE: to be landed as a separate commit -- single-step base==source
	 * store memory-retaint.
	 *
	 * A pointer-width store whose source register is also the tainted
	 * base/index register (e.g. `mov [rbx+0x10], rbx`) single-steps with the
	 * register untainted, so it writes the *clean* pointer to memory. The
	 * patched post-handler retaints that slot (dw_reprotect_context,
	 * base==source WRITE case in dw-disassembly.c), but the single-step path
	 * did not -- leaving an untainted pointer in memory. These fields carry the
	 * pending memory retaint from prepare_patch_disabled_step() to
	 * signal_trap(), applied after the step writes the slot.
	 */
	bool mem_retaint;
	uintptr_t mem_retaint_addr;
	uintptr_t mem_retaint_taint;
};

static __thread struct step_state step_state __attribute__((tls_model("initial-exec")));

static inline void step_state_clear(void)
{
	step_state.active = false;
	step_state.fault_rip = 0;
	step_state.repeat_insn = false;
	step_state.entry = NULL;
	step_state.nb_regs = 0;
	/* Separate commit: base==source store memory-retaint (see struct). */
	step_state.mem_retaint = false;
	step_state.mem_retaint_addr = 0;
	step_state.mem_retaint_taint = 0;
}

static bool step_state_needs_reprotect(void)
{
	for (size_t i = 0; i < step_state.nb_regs; i++) {
		if (step_state.regs[i].should_reprotect || step_state.regs[i].restore_exact)
			return true;
	}

	return false;
}

static void step_state_add_reg(int ucontext_index, uintptr_t taint, bool should_reprotect)
{
	for (size_t i = 0; i < step_state.nb_regs; i++) {
		if (step_state.regs[i].ucontext_index != ucontext_index)
			continue;

		/* If any alias indicates the register is overwritten, skip reprotect. */
		step_state.regs[i].should_reprotect &= should_reprotect;
		return;
	}

	if (step_state.nb_regs >= DW_STEP_MAX_REGS)
		return;

	step_state.regs[step_state.nb_regs++] = (struct step_reg){
		.ucontext_index = ucontext_index, .taint = taint, .should_reprotect = should_reprotect};
}

/*
 * Exact post-execution bounds check for a single-stepped conditional REP scan
 * (REPE/REPNE CMPS/SCAS). The pre-step check could vouch for the first element
 * only, because RCX is just an upper bound on the iteration count. After the
 * step, the advanced RSI/RDI in the trap ucontext expose the exact extent;
 * compare it against each tainted pointer operand saved in step_state (the
 * registers are still clean at this point, before reprotection).
 */
static void step_check_conditional_extent(ucontext_t *uctx)
{
	const struct insn_entry *entry = step_state.entry;

	if (!entry || !entry->repeat_conditional)
		return;

	for (unsigned i = 0; i < entry->nb_arg_m; i++) {
		const struct memory_arg *mem = &entry->arg_m[i];

		if (!mem->base_re || mem->base_re->ucontext_index < 0)
			continue;

		for (size_t j = 0; j < step_state.nb_regs; j++) {
			const struct step_reg *r = &step_state.regs[j];

			if (r->ucontext_index != mem->base_re->ucontext_index ||
			    r->restore_exact || !r->should_reprotect)
				continue;

			uintptr_t initial = (uintptr_t)dw_unprotect((void *)r->taint);
			uintptr_t final = (uintptr_t)dw_unprotect(
				(void *)dw_get_register(uctx, r->ucontext_index));
			uintptr_t scan_addr;
			size_t scan_size;

			if (string_scan_extent(initial, final, mem->length,
						  &scan_addr, &scan_size))
				dw_check_access(dw_reprotect((void *)scan_addr, (void *)r->taint),
						scan_size);
			break;
		}
	}
}

/*
 * Register a base register that was rewritten to an execution value for a
 * compound-taint SIB access. After the single step, its original (tainted)
 * value must be restored verbatim rather than re-derived from an object-id.
 */
static void step_state_add_restore(int ucontext_index, uintptr_t exact_value)
{
	for (size_t i = 0; i < step_state.nb_regs; i++) {
		if (step_state.regs[i].ucontext_index != ucontext_index)
			continue;

		step_state.regs[i].taint = exact_value;
		step_state.regs[i].should_reprotect = true;
		step_state.regs[i].restore_exact = true;
		return;
	}

	if (step_state.nb_regs >= DW_STEP_MAX_REGS)
		return;

	step_state.regs[step_state.nb_regs++] = (struct step_reg){
		.ucontext_index = ucontext_index, .taint = exact_value,
		.should_reprotect = true, .restore_exact = true};
}

/*
 * Prepare single-step processing for a patch-disabled faulting instruction.
 * We unprotect tainted registers in the signal ucontext, remember their
 * original tainted values for later reprotection in signal_trap(), and arm TF
 * only when at least one register needs to be reprotected after the instruction.
 */
static bool prepare_patch_disabled_step(const struct insn_entry *entry, ucontext_t *uctx)
{
	step_state_clear();
	if (!entry || !uctx)
		return false;

	step_state.fault_rip = entry->insn;
	step_state.repeat_insn = entry->repeat;
	step_state.entry = entry;
	size_t repeat_count = 1;

	if (entry->repeat) {
		const struct reg_entry *rcx_re = dw_get_reg_entry(X86_REG_RCX);
		if (rcx_re && rcx_re->ucontext_index >= 0)
			repeat_count = dw_get_register(uctx, rcx_re->ucontext_index);
	}

	for (unsigned i = 0; i < entry->nb_arg_m; i++) {
		const struct memory_arg *mem = &entry->arg_m[i];
		const struct reg_entry *re_base = mem->base_re;
		const struct reg_entry *re_index = mem->index_re;

		uintptr_t valueb = 0, valuei = 0;
		bool base_protected = false, index_protected = false;

		if (re_base && re_base->ucontext_index >= 0) {
			valueb = dw_get_register(uctx, re_base->ucontext_index);
			base_protected = dw_is_protected((void *)valueb);
		}
		if (re_index && re_index->ucontext_index >= 0) {
			valuei = dw_get_register(uctx, re_index->ucontext_index);
			index_protected = dw_is_protected((void *)valuei);
		}

		/*
		 * Compound taint: the protected object-id is carried by the aggregate
		 * base+index*scale+disp, not by a single register. The base then holds
		 * a scaled taint residue, never a protected pointer, even when its top
		 * bits happen to look like a tag (see
		 * dw_sib_base_carries_compound_taint).
		 */
		bool compound = re_base && re_base->ucontext_index >= 0 &&
				dw_sib_base_carries_compound_taint(valueb, valuei, mem->scale,
								   mem->displacement,
								   index_protected);
		if (compound)
			base_protected = false;

		if (base_protected) {
			bool reprotect = ((mem->base_access & CS_AC_WRITE) == 0);
			step_state_add_reg(re_base->ucontext_index, valueb, reprotect);
			dw_set_register(uctx, re_base->ucontext_index, (uintptr_t)dw_unprotect((void *)valueb));
		}

		if (index_protected) {
			bool reprotect = ((mem->index_access & CS_AC_WRITE) == 0);
			step_state_add_reg(re_index->ucontext_index, valuei, reprotect);
			dw_set_register(uctx, re_index->ucontext_index,
							(uintptr_t)dw_unprotect((void *)valuei));
		}

		/*
		 * Compound taint: only the index was untainted above. Rewrite the base
		 * to an execution value so the single-stepped instruction lands on the
		 * clean target, and remember to restore the original base verbatim
		 * after the step.
		 */
		if (compound) {
			uintptr_t valuei_clean = (uintptr_t)dw_unprotect((void *)valuei);
			uintptr_t valueb_exec = dw_sib_compound_base_exec(
				valueb, valuei, valuei_clean, mem->scale, mem->displacement);
			dw_set_register(uctx, re_base->ucontext_index, valueb_exec);

			/*
			 * Restore the original (tainted) base after the step, unless the
			 * instruction overwrites the base register itself.
			 */
			if ((mem->base_access & CS_AC_WRITE) == 0)
				step_state_add_restore(re_base->ucontext_index, valueb);
		}

		/*
		 * NOTE: to be landed as a separate commit -- single-step base==source
		 * store memory-retaint. When a pointer-width store's source register is
		 * also the tainted base/index (mem->base_access / index_access set), the
		 * single-step executes with that register untainted, so it writes the
		 * *clean* pointer to memory. Remember the destination slot and the
		 * original taint here so signal_trap() can retaint it after the step,
		 * mirroring dw_reprotect_context()'s base==source WRITE case
		 * (dw-disassembly.c:1944).
		 */
		if ((mem->length == sizeof(uintptr_t)) &&
		    ((mem->access & (CS_AC_READ | CS_AC_WRITE)) == CS_AC_WRITE) &&
		    ((mem->base_access && base_protected) ||
		     (mem->index_access && index_protected))) {
			uintptr_t clean_base = (uintptr_t)dw_unprotect((void *)valueb);
			uintptr_t clean_index = (uintptr_t)dw_unprotect((void *)valuei);
			step_state.mem_retaint = true;
			step_state.mem_retaint_addr =
				clean_base + clean_index * mem->scale + mem->displacement;
			step_state.mem_retaint_taint = base_protected ? valueb : valuei;
		}

		if (base_protected || index_protected) {
			uintptr_t addr = valueb + valuei * mem->scale + mem->displacement;
			bool df = (uctx->uc_mcontext.gregs[REG_EFL] & DW_EFLAGS_DF) != 0;
			uintptr_t check_addr;
			size_t check_size;

			string_access_range(addr, mem->length,
					       entry->repeat ? repeat_count : 0,
					       entry->repeat, entry->repeat_conditional, df,
					       &check_addr, &check_size);

			/* Size 0 (REP with RCX==0) means no access: nothing to check. */
			if (check_size != 0)
				dw_check_access((void *)check_addr, check_size);
		}
	}

	if (step_state.nb_regs == 0)
		return false;

	/*
	 * If every tainted base/index register is overwritten by the instruction,
	 * executing it with untainted operands is enough. The single-step trap would
	 * only clear state and return without reprotecting anything.
	 */
	if (!step_state_needs_reprotect() && !step_state.mem_retaint) {
		step_state_clear();
		return true;
	}

	step_state.active = true;
	uctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)DW_EFLAGS_TF;
	return true;
}

/*
 * Stage 2 of the SIGSEGV emulate-and-skip plan. For an eligible fixed-field
 * `mov` (entry->fast_kind == DW_FAST_MOV_FIXED_FIELD) that faulted on a tainted
 * base register, emulate the access in place inside the SIGSEGV handler and
 * advance RIP past the instruction. This takes a single signal instead of the
 * SIGSEGV + TF single-step pair. The address-generation base is not
 * pre-untainted in the ucontext; any register mutation below comes only from
 * the emulated mov itself, so there is no old base taint to restore.
 *
 * Returns true when the instruction was emulated and RIP advanced (the caller
 * must sigreturn immediately). Returns false when the base register is not
 * actually tainted -- tainting did not cause this fault, so it is a genuine
 * access violation and the caller falls back to the existing path.
 *
 * The caller restricts this to in-place patch-disabled sites (entry->patch_insn
 * == 0); OLX overlapping-patch children stay on the proven single-step path.
 */
static bool emulate_fast_mov_and_skip(const struct insn_entry *entry, ucontext_t *uctx)
{
	uintptr_t base_raw = dw_get_register(uctx, entry->fast_base_uctx);

	if (!dw_is_protected((void *)base_raw))
		return false;

	uintptr_t real = (uintptr_t)dw_unprotect((void *)base_raw);
	uintptr_t addr = real + (uintptr_t)entry->fast_disp;

	/*
	 * Bounds check before touching memory. Pass the tainted pointer (taint bits
	 * intact, displacement applied) so the helper recovers the object-id and
	 * validates [addr, addr + width). A false result -- out-of-bounds or an
	 * invalid/freed taint -- means real may be unmapped or protected; emulating
	 * the access here would nested-fault inside the signal handler. Fall back to
	 * the single-step path, which executes the instruction natively (so a
	 * genuine fault is redelivered as a fresh signal) and emits the one
	 * authoritative violation report. A true result guarantees addr is backed by
	 * a live allocation, so the inline load/store below cannot fault.
	 */
	if (!dw_access_in_bounds((void *)(base_raw + (uintptr_t)entry->fast_disp),
				 entry->fast_width))
		return false;

	if (entry->fast_is_load) {
		uintptr_t dst = dw_get_register(uctx, entry->fast_dst_uctx);
		/*
		 * When a byte/word load writes the same canonical register used as the
		 * tainted base (e.g. `mov al, [rax]`), the single-step fallback first
		 * unprotects the base and then native x86 preserves the upper bytes of
		 * that clean value. Start from `real` here to preserve that behavior.
		 */
		if (entry->fast_dst_uctx == entry->fast_base_uctx &&
		    entry->fast_width < 4)
			dst = real;
		switch (entry->fast_width) {
		case 1:
			dst = (dst & ~(uintptr_t)0xFF) | *(volatile uint8_t *)addr;
			break;
		case 2:
			dst = (dst & ~(uintptr_t)0xFFFF) | *(volatile uint16_t *)addr;
			break;
		case 4:
			/* 32-bit mov zero-extends the full 64-bit destination greg. */
			dst = *(volatile uint32_t *)addr;
			break;
		default: /* 8 */
			dst = *(volatile uint64_t *)addr;
			break;
		}
		dw_set_register(uctx, entry->fast_dst_uctx, dst);
	} else {
		uintptr_t src = dw_get_register(uctx, entry->fast_dst_uctx);
		switch (entry->fast_width) {
		case 1:
			*(volatile uint8_t *)addr = (uint8_t)src;
			break;
		case 2:
			*(volatile uint16_t *)addr = (uint16_t)src;
			break;
		case 4:
			*(volatile uint32_t *)addr = (uint32_t)src;
			break;
		default: /* 8 */
			*(volatile uint64_t *)addr = (uint64_t)src;
			break;
		}
	}

	/* Skip the original mov: single sigreturn, no TF/retaint bookkeeping. */
	uctx->uc_mcontext.gregs[REG_RIP] += (greg_t)entry->insn_length;
	return true;
}

static inline void dw_copy_fault_gregs(greg_t dst[NGREG], const greg_t src[NGREG])
{
	for (size_t i = 0; i < NGREG; i++)
		dst[i] = src[i];
}

static inline void dw_fault_gregs_to_uctx(ucontext_t *uctx, const greg_t gregs[NGREG])
{
	for (size_t i = 0; i < NGREG; i++)
		uctx->uc_mcontext.gregs[i] = gregs[i];
}

static inline void dw_uctx_to_trampoline_frame(const ucontext_t *uctx,
											   struct trampoline_gpr_frame *frame)
{
	frame->rax = uctx->uc_mcontext.gregs[REG_RAX];
	frame->rbx = uctx->uc_mcontext.gregs[REG_RBX];
	frame->rcx = uctx->uc_mcontext.gregs[REG_RCX];
	frame->rdx = uctx->uc_mcontext.gregs[REG_RDX];
	frame->rsi = uctx->uc_mcontext.gregs[REG_RSI];
	frame->rdi = uctx->uc_mcontext.gregs[REG_RDI];
	frame->rbp = uctx->uc_mcontext.gregs[REG_RBP];
	frame->r8 = uctx->uc_mcontext.gregs[REG_R8];
	frame->r9 = uctx->uc_mcontext.gregs[REG_R9];
	frame->r10 = uctx->uc_mcontext.gregs[REG_R10];
	frame->r11 = uctx->uc_mcontext.gregs[REG_R11];
	frame->r12 = uctx->uc_mcontext.gregs[REG_R12];
	frame->r13 = uctx->uc_mcontext.gregs[REG_R13];
	frame->r14 = uctx->uc_mcontext.gregs[REG_R14];
	frame->r15 = uctx->uc_mcontext.gregs[REG_R15];
	frame->rflags = uctx->uc_mcontext.gregs[REG_EFL];
}

/* Preserving AVX/AVX-512 state across trampoline calls. */
static int dw_xsave_enabled = 0;
static uint64_t dw_xsave_size = 0;
static uint64_t dw_xsave_mask = 0;

static inline uint64_t dw_xgetbv(uint32_t index)
{
	uint32_t eax, edx;
	__asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(index));
	return ((uint64_t)edx << 32) | eax;
}

static void dw_init_xsave_state(void)
{
	unsigned int eax, ebx, ecx, edx;

	dw_xsave_enabled = 0;
	dw_xsave_size = 0;
	dw_xsave_mask = 0;

	if (!dw_cpuid_has_leaf(1))
		return;
	dw_cpuid(1, 0, &eax, &ebx, &ecx, &edx);

	if ((ecx & ((1u << 26) | (1u << 27))) != ((1u << 26) | (1u << 27)))
		return;

	if (!dw_cpuid_has_leaf(0xD))
		return;
	dw_cpuid(0xD, 0, &eax, &ebx, &ecx, &edx);

	uint64_t supported = ((uint64_t)edx << 32) | eax;
	uint64_t xcr0 = dw_xgetbv(0);
	uint64_t mask = xcr0 & supported;

	if (mask == 0 || ebx < 512 + 64)
		return;

	dw_xsave_mask = mask;
	dw_xsave_size = ebx;
	dw_xsave_enabled = 1;
}

DW_NOINLINE DW_USED
static uintptr_t handle_seg_fault(struct trampoline_gpr_frame *frame)
{
	uintptr_t fault_rip = tramp_ctx.fault_rip;
	uintptr_t resume_rip = fault_rip;
	bool save_active = dw_protect_active;
	bool created_out = false;
	ucontext_t fault_uctx = {0};
	struct post_safe_site_rb safe_sites = {.head = 0, .count = 0};

	dw_protect_active = false;

	dw_fault_gregs_to_uctx(&fault_uctx, tramp_ctx.fault_gregs);

	struct insn_entry *entry =
		dw_create_instruction_entry(insn_table, fault_rip, &fault_uctx, &created_out, &safe_sites);

	if (entry == NULL) {
		ucontext_t *forward_uctx = (ucontext_t *)tramp_ctx.fault_context;
		if (!forward_uctx)
			forward_uctx = &fault_uctx;

		void *saved_bt_seed = bt_signal_seed;
		bt_signal_seed = forward_uctx;
		DW_LOG(WARNING, MAIN,
			   "Segfault on instruction (0x%llx) without protected memory arguments, forwarding to "
			   "saved handler\n",
			   fault_rip);

		bool success = forward_to_saved_handler(
			tramp_ctx.sig, tramp_ctx.has_siginfo ? &tramp_ctx.siginfo : NULL, forward_uctx);
		if (!success) {
			DW_LOG(ERROR, MAIN,
				   "Segfault on instruction (0x%llx) without protected memory arguments, "
				   "no saved handler\n",
				   fault_rip);
		}
		bt_signal_seed = saved_bt_seed;
		resume_rip = (uintptr_t)forward_uctx->uc_mcontext.gregs[REG_RIP];
		dw_uctx_to_trampoline_frame(forward_uctx, frame);
		goto out;
	}

	if (created_out)
		DW_LOG(DEBUG, MAIN, "Thread %u has created a new entry for instruction 0x%llx\n", gettid(),
			   entry->insn);

	if (entry) {
		if (created_out && !entry->patch_disabled) {
			int patch_rc = dw_patch_entry(entry, &safe_sites);
			if (patch_rc == 0) {
				atomic_store_explicit(&entry->state, ENTRY_READY, memory_order_release);
				DW_LOG(DEBUG, MAIN,
					   "Patch summary for 0x%llx: Post-handler: %s, Deferred: %s, Strategy: %s\n",
					   entry->insn, entry->post_handler ? "Yes" : "No",
					   entry->deferred_post_handler ? "Yes" : "No", strategy_name(entry->strategy));
			} else {
				/*
				 * Patching failed - either no JUMP/TRAP could be installed at this site,
				 * or an overlapping patch for a relocated (OLX) instruction failed. Degrade
				 * to single-stepping rather than marking the entry FAILED (which would refault
				 * and ultimately abort with no saved handler): mark it patch-disabled and
				 * READY so the signal handler's single-step path takes over on every subsequent
				 * fault on this instruction.
				 *
				 * Eligible fixed-field movs (strategy DW_PATCH_EMULATE) reach here by
				 * design when JUMP could not be installed: TRAP is intentionally skipped
				 * so the signal handler emulates and skips them in one signal instead of
				 * single-stepping. This is the expected route, not a failure.
				 */
				entry->patch_disabled = true;
				atomic_store_explicit(&entry->state, ENTRY_READY, memory_order_release);
				if (entry->strategy == DW_PATCH_EMULATE)
					DW_LOG(DEBUG, MAIN,
						   "Instruction 0x%llx not JUMP-patchable; routing to SIGSEGV "
						   "emulate-and-skip\n", entry->insn);
				else if (entry->patch_insn)
					DW_LOG(WARNING, MAIN,
						   "Failed to install overlapping patch for OLX instruction 0x%llx "
						   "(original 0x%llx, rc=%d); falling back to single-step\n",
						   entry->insn, entry->patch_insn, patch_rc);
				else
					DW_LOG(WARNING, MAIN,
						   "Failed to patch instruction 0x%llx (rc=%d); falling back to single-step\n",
						   entry->insn, patch_rc);
			}
		}

		/*
		 * Variant A loop-exit: this fault is the loop entry. There is no
		 * pre-probe, so strip the invariant base here and resume native
		 * execution; the loop body runs clean and the deferred post at the
		 * fall-through exit re-applies the taint. Reflect the stripped base
		 * back into the trampoline frame so the resume lands on a clean EA.
		 */
		if (created_out && entry->loop_exit_activate &&
		    dw_loop_exit_activate_context(entry, &fault_uctx))
			dw_uctx_to_trampoline_frame(&fault_uctx, frame);
	}

out:
	tramp_ctx.fault_context = NULL;
	tramp_ctx.has_siginfo = false;
	dw_protect_active = save_active;
	return resume_rip;
}

/*
 * Trampoline to transfer control to handle_seg_fault function to avoid disassembling and patching
 * instructions in the signal handler. The trampoline performs the following steps:
 *    1. Preserve faulting thread registers and flags
 *    2. Call the function responsible for disassembly and patching instructions
 *    3. Jump back to the original faulting RIP
 */
__attribute__((naked, used))
static void handle_seg_fault_trampoline(void)
{
	__asm__ volatile(
		/* Avoid clobbering the SysV red zone of the faulting frame */
		"leaq -128(%%rsp), %%rsp\n\t"
		"leaq -8(%%rsp), %%rsp\n\t"
		/* Save flags/GPRs */
		"pushfq\n\t"
		"pushq %%rax\n\t"
		"pushq %%rbx\n\t"
		"pushq %%rcx\n\t"
		"pushq %%rdx\n\t"
		"pushq %%rsi\n\t"
		"pushq %%rdi\n\t"
		"pushq %%rbp\n\t"
		"pushq %%r8\n\t"
		"pushq %%r9\n\t"
		"pushq %%r10\n\t"
		"pushq %%r11\n\t"
		"pushq %%r12\n\t"
		"pushq %%r13\n\t"
		"pushq %%r14\n\t"
		"pushq %%r15\n\t"
		/* Keep a pointer to the saved frame. */
		"movq %%rsp, %%r12\n\t"
		/* Choose XSAVE when enabled, otherwise use FXSAVE. */
		"cmpl $0, %0\n\t"
		"je fxsave_path\n\t"
		/* Save/restore full XSAVE state (AVX/AVX-512). */
		"subq %1, %%rsp\n\t"
		"andq $-64, %%rsp\n\t"
		"lea 512(%%rsp), %%rdi\n\t"
		"cld\n\t"
		"xorl %%eax, %%eax\n\t"
		"movl $8, %%ecx\n\t"
		"rep stosq\n\t"
		"movq %2, %%rax\n\t"
		"movq %%rax, %%rdx\n\t"
		"shr $32, %%rdx\n\t"
		"xsave64 (%%rsp)\n\t"
		/* Call our trampoline */
		"movq %%r12, %%rdi\n\t"
		"callq handle_seg_fault\n\t"
		"movq %%rax, %%r11\n\t"
		"movq %2, %%rax\n\t"
		"movq %%rax, %%rdx\n\t"
		"shr $32, %%rdx\n\t"
		"xrstor64 (%%rsp)\n\t"
		"jmp restore_path\n\t"
		"fxsave_path:\n\t"
		/* Save/restore x87+SSE state to keep the injected call transparent. */
		"subq $528, %%rsp\n\t"
		"andq $-16, %%rsp\n\t"
		"fxsave64 (%%rsp)\n\t"
		/* Call our trampoline */
		"movq %%r12, %%rdi\n\t"
		"callq handle_seg_fault\n\t"
		"movq %%rax, %%r11\n\t"
		"fxrstor64 (%%rsp)\n\t"
		"restore_path:\n\t"
		/* Restore GPRs/flags and resume at the saved RIP.*/
		"movq %%r12, %%rsp\n\t"
		"movq %%r11, 128(%%rsp)\n\t"
		"popq %%r15\n\t"
		"popq %%r14\n\t"
		"popq %%r13\n\t"
		"popq %%r12\n\t"
		"popq %%r11\n\t"
		"popq %%r10\n\t"
		"popq %%r9\n\t"
		"popq %%r8\n\t"
		"popq %%rbp\n\t"
		"popq %%rdi\n\t"
		"popq %%rsi\n\t"
		"popq %%rdx\n\t"
		"popq %%rcx\n\t"
		"popq %%rbx\n\t"
		"popq %%rax\n\t"
		"popfq\n\t"
		"leaq 8(%%rsp), %%rsp\n\t"
		"leaq 128(%%rsp), %%rsp\n\t"
		/* Jump back to faulting RIP */
		"jmp *-136(%%rsp)\n\t"
		:
		: "m"(dw_xsave_enabled), "m"(dw_xsave_size), "m"(dw_xsave_mask)
		: "memory");
}

/*
 * Forward a signal to any previously installed handler.
 *
 * Some runtimes (e.g., Fortran) may install their own handlers. Therefore, the role
 * of this function is to forward the signal to one of them.
 */
static bool forward_to_saved_handler(int sig, siginfo_t *info, void *uctx)
{
	struct sigaction saved;

	if (!get_saved_sigaction(sig, &saved))
		return false;

	/* If the handler expects the 3-argument form */
	if ((saved.sa_flags & SA_SIGINFO) &&
		saved.sa_sigaction != NULL &&
		saved.sa_sigaction != (void *)SIG_DFL &&
		saved.sa_sigaction != (void *)SIG_IGN)
	{
		saved.sa_sigaction(sig, info, uctx);
		return true;
	}

	/* Otherwise fall back to the classic one-argument handler */
	sighandler_t handler = saved.sa_handler;

	if (handler == SIG_IGN || handler == NULL)
		return false;

	if (handler == SIG_DFL)
	{
		/* Hand control back to the kernel’s default behaviour */
		dw_libc_sigaction(sig, &saved);
		raise(sig);
		return true;
	}

	handler(sig);
	return true;
}

/*
 * Single-step trap is used to retaint pointers after executing patch-disabled instructions.
 * We delegate breakpoint traps to libpatch.
 */
static void signal_trap(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uctx = (ucontext_t *)context;

	/* Single-step trap triggered by TF. */
	if (info && info->si_code == TRAP_TRACE) {
		bool guard_trace_handled = guard_enabled && dw_guard_handle_trap(context);
		if (step_state.active && uctx) {
			uintptr_t trap_rip = (uintptr_t)uctx->uc_mcontext.gregs[REG_RIP];
			bool same_rip = (trap_rip == step_state.fault_rip);

			/*
			 * REP instructions can trigger TRAP_TRACE while RIP still points at
			 * the same instruction (single-step per iteration). If we re-taint
			 * immediately, the next iteration can fault again on the same RIP.
			 */
			if (step_state.repeat_insn && same_rip) {
				uctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)DW_EFLAGS_TF;
				return;
			}

			/* Stop single-stepping first. */
			uctx->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)DW_EFLAGS_TF;

			/* Validate the exact extent of conditional REP scans before
			 * the pointer registers are retainted below. */
			step_check_conditional_extent(uctx);

			for (size_t i = 0; i < step_state.nb_regs; i++) {
				const struct step_reg *r = &step_state.regs[i];

				/* Compound-taint base: restore the original value verbatim. */
				if (r->restore_exact) {
					dw_set_register(uctx, r->ucontext_index, r->taint);
					continue;
				}

				if (!r->should_reprotect)
					continue;

				uintptr_t value_new = dw_get_register(uctx, r->ucontext_index);
				dw_set_register(uctx, r->ucontext_index,
								(uintptr_t)dw_reprotect((void *)value_new, (void *)r->taint));
			}

			/*
			 * NOTE: to be landed as a separate commit -- single-step base==source
			 * store memory-retaint. The step wrote the clean pointer to memory;
			 * retaint that slot now (mirrors dw_reprotect_context 1944).
			 */
			if (step_state.mem_retaint) {
				void **slot = (void **)step_state.mem_retaint_addr;
				*slot = dw_reprotect(*slot, (void *)step_state.mem_retaint_taint);
			}

			step_state_clear();
			return;
		}

		if (guard_trace_handled)
			return;

		/*
		 * This trap was not generated by us and libpatch does not use this kind of traps.
		 */
		DW_LOG(WARNING, MAIN, "Received a trap signal (TF) with no active single-step state.\n");
		if (!forward_to_saved_handler(sig, info, context))
			DW_LOG(ERROR, MAIN,
				   "Failed to forward the trap signal (TF) to a registered handler.\n");
		return;
	}

	/* Breakpoint / other SIGTRAP (int3): let libpatch handle it. */
	libpatch_on_trap(sig, info, context);
}

/*
 * A protected object was presumably accessed, raising a signal (SIGSEGV or SIGBUS)
 */
void signal_protected(int sig, siginfo_t *info, void *context)
{
	bt_signal_seed = context;

	/*
	 * We should not have any tainted pointer access while in the handler.
	 * It is not reentrant and signals are blocked anyway.
	 */
	bool save_active = dw_protect_active;
	dw_protect_active = false;

	/*
	 * Guard-page faults hit a canonical (untainted) pointer, so they would
	 * otherwise flow all the way to handle_seg_fault's "no protected memory
	 * arguments" forward path. Intercept here on si_addr to emit a precise
	 * guard report (and abort, by default) before any wrapper/tainted logic.
	 */
	if (guard_enabled && info && dw_guard_handle_fault(info->si_addr, context)) {
		dw_protect_active = save_active;
		bt_signal_seed = NULL;
		return;
	}

	/*
	 * Check if we are within wrapped / inactive functions where this signal
	 * should not happen
	 */
	if (!save_active)
		DW_LOG(ERROR, MAIN, "Signal received while within wrappers\n");

	// Get the instruction address
	ucontext_t *uctx = ((ucontext_t *) context);
	uintptr_t fault_insn = uctx->uc_mcontext.gregs[REG_RIP];
	struct insn_entry *entry = dw_get_instruction_entry(insn_table, fault_insn);

	/*
	 * Fast-path for known patch-disabled (library/OLX) instructions.
	 * We untaint and arm TF directly in the actual signal ucontext instead of
	 * going through the trampoline, avoiding early TRAP_TRACE in trampoline code.
	 */
	if (entry && (entry->patch_disabled || entry->patch_insn)) {
		if (unlikely(dw_stats_enabled))
			atomic_fetch_add_explicit(&entry->hit_count, 1, memory_order_relaxed);

		/*
		 * Variant A loop-exit: each subsequent loop entry re-faults here.
		 * Re-strip the invariant base in the signal ucontext and resume
		 * native execution; the deferred loop-exit post re-applies the taint.
		 * Must precede emulate/single-step: a loop-exit entry is serviced by
		 * re-strip activation, never by emulate-and-skip or TF single-step.
		 */
		if (entry->loop_exit_activate &&
		    dw_loop_exit_activate_context(entry, uctx)) {
			dw_protect_active = save_active;
			bt_signal_seed = NULL;
			return;
		}

		/*
		 * Emulate-and-skip fast path for eligible in-place fixed-field movs:
		 * service the fault with one signal instead of the single-step pair.
		 * OLX overlap children (patch_insn != 0) stay on the single-step path.
		 */
		if (entry->fast_kind == DW_FAST_MOV_FIXED_FIELD && !entry->patch_insn &&
		    emulate_fast_mov_and_skip(entry, uctx)) {
			dw_protect_active = save_active;
			bt_signal_seed = NULL;
			return;
		}

		if (prepare_patch_disabled_step(entry, uctx)) {
			dw_protect_active = save_active;
			bt_signal_seed = NULL;
			return;
		}

		DW_LOG(WARNING, MAIN,
			   "Patch-disabled instruction 0x%llx could not arm single-step "
			   "(no supported tainted GPR operands), forwarding to saved handler\n",
			   (unsigned long long)entry->insn);

		dw_protect_active = save_active;
		bt_signal_seed = NULL;
		bool success = forward_to_saved_handler(sig, info, context);
		if (!success) {
			DW_LOG(ERROR, MAIN,
				   "Patch-disabled instruction 0x%llx could not arm single-step and no saved "
				   "handler is installed\n",
				   (unsigned long long)entry->insn);
		}
		return;
	}

	/* Fallback path: create/patch entry through the trampoline context. */
	tramp_ctx.sig = sig;
	tramp_ctx.has_siginfo = (info != NULL);
	if (info)
		tramp_ctx.siginfo = *info;

	tramp_ctx.fault_rip = fault_insn;
	tramp_ctx.fault_context = context;
	dw_copy_fault_gregs(tramp_ctx.fault_gregs, uctx->uc_mcontext.gregs);
	uctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)handle_seg_fault_trampoline;

	dw_protect_active = save_active;
	bt_signal_seed = NULL;
}

/*
 * Since this library is activated by LD_PRELOAD, we cannot use the main function argv
 * to receive arguments. We use environment variables instead.
 */

/* Range of object sizes to protect, by default protect all */
static size_t min_protect_size = 0, max_protect_size = ULONG_MAX;

/*
 * What objects in sequence to protect, from (first) to (first + max)
 * By default protect all
 */
static atomic_ulong nb_protected = 0, nb_protected_candidates = 0;
static long unsigned first_protected = 0, max_nb_protected = ULONG_MAX;

/* Use extended checking of coherency */
static bool check_handling = false;
static bool dump_memory_map = false;

/* Verbosity of messages */
static enum dw_log_level log_level = 0;

DW_INTERNAL bool dw_stats_enabled = false;

/*
 * Generate a statistics file with instruction hits when stats are enabled.
 */
static char *stats_file = ".taintstats.txt";

/*
 * This is the initialisation function called at preload time
 */
extern void DW_CONSTRUCTOR(65535)
dw_init()
{
	// Get the parameters passed as environment variables
	char *arg = getenv("DW_MIN_SIZE");
	if (arg != NULL) min_protect_size = atol(arg);

	arg = getenv("DW_MAX_SIZE");
	if (arg != NULL) max_protect_size = atol(arg);

	arg = getenv("DW_MAX_NB_PROTECTED");
	if (arg != NULL) max_nb_protected = atol(arg);

	arg = getenv("DW_FIRST_PROTECTED");
	if (arg != NULL) first_protected = atol(arg);

	arg = getenv("DW_INSN_ENTRIES");
	if (arg != NULL) nb_insn_olx_entries = atol(arg);

	arg = getenv("DW_LOG_LEVEL");
	if (arg != NULL) { log_level = atoi(arg); dw_set_log_level(log_level); }

	arg = getenv("DW_STATS_FILE");
	if (arg != NULL) stats_file = arg;

	arg = getenv("DW_STATS_ENABLED");
	if (arg != NULL && atoi(arg) != 0) dw_stats_enabled = true;

	arg = getenv("DW_CHECK_HANDLING");
	if (arg != NULL && atoi(arg) == 1) { check_handling = true; dw_set_check_handling(check_handling); }

	arg = getenv("DW_DUMP_MEMORY_MAP");
	if (arg != NULL && atoi(arg) == 1)
		dump_memory_map = true;
	dw_set_dump_memory_map(dump_memory_map);

	/* Guard-page allocation mode for large objects (opt-in). */
	size_t guard_min_size = 0;
	size_t guard_max_objects = 1024;
	bool guard_abort = true;
	arg = getenv("DW_GUARD_MIN_SIZE");
	if (arg != NULL) guard_min_size = atol(arg);
	arg = getenv("DW_GUARD_MAX_OBJECTS");
	if (arg != NULL) guard_max_objects = atol(arg);
	arg = getenv("DW_GUARD_ABORT");
	if (arg != NULL) guard_abort = (atoi(arg) != 0);
	dw_guard_configure(guard_min_size, guard_max_objects, guard_abort);
	guard_enabled = (guard_min_size > 0);

	bool show_banner = false;
	arg = getenv("DW_SHOW_BANNER");
	if (arg != NULL && atoi(arg) == 1)
		show_banner = true;

	if (show_banner) {
		dw_fprintf(2,
		"============================================================\n"
		"                  MallocSan Runtime Initialized              \n"
		"                       (LD_PRELOAD active)                   \n"
		"============================================================\n"
		" Object Selection:\n"
		"   min_size            : %lu bytes\n"
		"   max_size            : %lu bytes\n"
		"   first_protected     : %lu (allocation index)\n"
		"   max_nb_protected    : %lu objects\n"
		"\n"
		" Instrumentation:\n"
		"   insn_entries        : %lu\n"
		"   strategy            : %s (fallback TRAP)\n"
		"   check_handling      : %s\n"
		"\n"
		" Logging / Statistics:\n"
		"   log_level           : %d\n"
		"   dump_memory_map     : %s\n"
		"   stats_file          : %s\n"
		"============================================================\n",
		min_protect_size, max_protect_size, first_protected, max_nb_protected,
		nb_insn_olx_entries, strategy_name(dw_strategy), check_handling ? "enabled" : "disabled",
		log_level, dump_memory_map ? "enabled" : "disabled",
		dw_stats_enabled ? stats_file : "disabled");
	}

	// Initialise the different modules
	insn_table = dw_init_instruction_table(nb_insn_olx_entries);
	dw_protect_init();
	dw_init_xsave_state();

	/*
	 * We use an alternate stack to allow handlers to run safely even when the
	 * application stack is near exhaustion.
	 */
	stack_t ss;
	size_t ss_size = 16 * PAGE_SIZE;
	int ret;
	struct sigaction sa;

	ss.ss_sp = malloc(ss_size);
	ss.ss_size = ss_size;
	ss.ss_flags = 0;
	ret = sigaltstack(&ss, NULL);
	if (ret < 0)
		DW_LOG(ERROR, MAIN, "Sigaltstack failed\n");

	dw_patch_runtime_init();
	DW_LOG(DEBUG, PATCH, "Patch init\n");

	/*
	 * Install our SIGTRAP handler after initializing libpatch.
	 *
	 * libpatch may install its own SIGTRAP handler during patch_init(). We need
	 * our handler to stay active to support single-stepping patch-disabled
	 * faults while still delegating non-trace traps to libpatch.
	 */
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sigfillset(&sa.sa_mask);
	sa.sa_sigaction = signal_trap;

	ret = dw_libc_sigaction(SIGTRAP, &sa);
	if (ret < 0)
		DW_LOG(ERROR, MAIN, "Sigaction SIGTRAP failed\n");

	/* Insert the SIGSEGV/SIGBUS handlers to catch protected pointers. */
	sa.sa_sigaction = signal_protected;

	ret = dw_libc_sigaction(SIGSEGV, &sa);
	if (ret < 0)
		DW_LOG(ERROR, MAIN, "Sigaction SIGSEGV failed\n");

	ret = dw_libc_sigaction(SIGBUS, &sa);
	if(ret < 0)
		DW_LOG(ERROR, MAIN, "Sigaction SIGBUS failed\n");

	dw_exec_policy_init();
	// start intercepting allocation functions
	atomic_store_explicit(&dw_fully_initialized, 1, memory_order_release);
	dw_protect_active = true;
}

extern void __attribute__((destructor)) dw_fini()
{
	// Generate a statistics file
	if (dw_stats_enabled) {
		int fd = open(stats_file, O_WRONLY | O_CREAT | O_TRUNC,
				S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP);
		if (fd < 0)
			DW_LOG(WARNING, MAIN, "Cannot open file '%s' to write statistics\n", stats_file);
		else {
			dw_fprintf(fd, "There was a total of %d protected malloc on %d candidates\n\n",
				   nb_protected, nb_protected_candidates);
			dw_print_instruction_entries(insn_table, fd);
			close(fd);
		}
	}
	dw_protect_active = false;
	// If there could be remaining tainted pointers, do not free the table
	// dw_fini_instruction_table(insn_table);
	// dw_patch_fini();

	dw_patch_worker_stop();
}

/*
 * Filter the objects to be tainted according to size range and rank in the
 * allocation sequence.
 */
static bool check_candidate(size_t size)
{
	if (size >= min_protect_size && size <= max_protect_size) {
		atomic_fetch_add(&nb_protected_candidates, 1);
		if (nb_protected_candidates > first_protected &&
				nb_protected < max_nb_protected) {
			atomic_fetch_add(&nb_protected, 1);;
			return true;
		}
	}
	return false;
}

/*
 * For now we will not taint objects allocated from libraries, and we assume
 * that this starts at that address. We should read /proc/self/maps and let the
 * user specify which libraries to exclude from tainting allocations.
 */
static void *library_start = (void *)0x700000000000;

static bool check_caller(void *caller)
{
	return caller < library_start;
}

/*
 * Common malloc that checks if the object should be tainted.
 */
static void *malloc2(size_t size, void *caller)
{
	if (!atomic_load_explicit(&dw_fully_initialized, memory_order_acquire)) {
		return __libc_malloc(size);
	}

	void *ret = NULL;
	bool save_active = dw_protect_active;
	dw_protect_active = false;

	if (save_active) {
		if (check_caller(caller)) {
			/* Prefer a guard-page allocation for large objects when enabled. */
			if (guard_enabled && dw_guard_enabled_for_size(size))
				ret = dw_guard_malloc(size, caller);
			/* Fall back to OID tainting if guard mode declined the request. */
			if (ret == NULL && check_candidate(size))
				ret = dw_malloc_protect(size, caller);
		} else
			DW_LOG(TRACE, MAIN, "Not tainting malloc, caller from library\n");
	}
	if (ret == NULL)
		ret = __libc_malloc(size);

	dw_protect_active = save_active;
	DW_LOG(TRACE, MAIN, "Malloc %p, size %lu, caller %p, nb_candidates %lu\n", ret,
		   size, caller, nb_protected_candidates);

	return ret;
}

DW_INTERNAL void *dw_malloc_caller(size_t size, void *caller)
{
	return malloc2(size, caller);
}

/*
 * Normal malloc, note the caller and call the common malloc.
 */
void *malloc(size_t size)
{
	return malloc2(size, __builtin_return_address(0));
}

/*
 * We allocate the new object, copy the old to the new, free the old.
 */
void *realloc(void *ptr, size_t size)
{
	if (ptr == NULL)
		return malloc2(size, __builtin_return_address(0));

	if (size == 0) {
		free(ptr);
		return NULL;
	}

	/*
	 * For guard allocations, check whether the new size fits within the
	 * existing mapping's accessible region (user..guard_page). If so, just
	 * update the recorded size and return the same pointer: no new mmap, no
	 * copy, no munmap. This covers the common realloc-to-slightly-larger and
	 * all realloc-to-smaller cases for guarded objects.
	 */
	if (guard_enabled && dw_guard_realloc_inplace(ptr, size))
		return ptr;

	void *ret = malloc2(size, __builtin_return_address(0));
	if (ret == NULL)
		return NULL;

	/*
	 * Guard pointers are untainted, so dw_get_size() would mis-route them to
	 * malloc_usable_size (invalid for an mmap region). Resolve the size from
	 * the guard table first when guard mode is on.
	 */
	size_t old_size;
	if (!(guard_enabled && dw_guard_get_size(ptr, &old_size)))
		old_size = dw_get_size(ptr);
	size_t copy_size = old_size < size ? old_size : size;

	void *dst = dw_unprotect(ret);
	void *src = dw_unprotect(ptr);
	memcpy(dst, src, copy_size);

	free(ptr);
	return ret;
}

int posix_memalign(void **memptr, size_t alignment, size_t size)
{
	*memptr = NULL;

	if (!(alignment >= sizeof(void *) && (alignment & (alignment - 1)) == 0))
		return EINVAL;

	if (!atomic_load_explicit(&dw_fully_initialized, memory_order_acquire)) {
		void *ret = __libc_memalign(alignment, size);
		if (!ret)
			return ENOMEM;
		*memptr = ret;
		return 0;
	}

	void *ret = NULL;
	bool save_active = dw_protect_active;
	dw_protect_active = false;

	if (save_active && check_caller(__builtin_return_address(0))) {
		if (check_candidate(size))
			ret = dw_memalign_protect(alignment, size, __builtin_return_address(0));
		else
			ret = NULL;
	}

	if (ret == NULL)
		ret = __libc_memalign(alignment, size);

	dw_protect_active = save_active;

	if (!ret)
		return ENOMEM;

	*memptr = ret;
	DW_LOG(TRACE, MAIN, "posix_memalign %p, size %lu, nb_candidates %lu\n", ret,
		   size, nb_protected_candidates);
	return 0;
}

void *memalign(size_t alignment, size_t size)
{
	if (!atomic_load_explicit(&dw_fully_initialized, memory_order_acquire)) {
		return __libc_memalign(alignment, size);
	}

	void *ret;
	bool save_active = dw_protect_active;
	dw_protect_active = false;

	if (save_active && check_caller(__builtin_return_address(0)) && check_candidate(size))
		ret = dw_memalign_protect(alignment, size, __builtin_return_address(0));
	else
		ret = __libc_memalign(alignment, size);

	dw_protect_active = save_active;
	DW_LOG(TRACE, MAIN, "Memalign %p, size %lu, nb_candidates %lu\n", ret,
		   size, nb_protected_candidates);

	return ret;
}

void *calloc(size_t nmemb, size_t size)
{
	size_t total;

	if (__builtin_mul_overflow(nmemb, size, &total)) {
		errno = ENOMEM;
		return NULL;
	}

	void *ret = malloc2(total, __builtin_return_address(0));
	if (ret != NULL)
		__builtin_memset(dw_unprotect(ret), 0, total);

	return ret;
}

void free(void *ptr)
{
	/*
	 * We intentionally avoid using TLS variables (i.e., dw_protect_active) in this free() wrapper.
	 * During MallocSan startup, glibc's TLS machinery may call free() while setting up per-thread
	 * TLS blocks; if our wrapper then accesses __thread variables, that TLS access triggers another
	 * free(), causing infinite recursion.
	 *
	 * A global recursion guard (e.g., static int in_free) would prevent this but would let other
	 * threads skip MallocSan while the guard is set, which let dangling records in oids[] array.
	 */
	if (!atomic_load_explicit(&dw_fully_initialized, memory_order_acquire)) {
		__libc_free(ptr);
		return;
	}

	/*
	 * Guard pointers are untainted canonical pointers backed by mmap, so they
	 * must be intercepted before dw_is_protected() (which would route them to
	 * __libc_free). dw_guard_free O(1)-rejects non-guard pointers.
	 */
	if (guard_enabled && dw_guard_free(ptr))
		return;

	if (dw_is_protected(ptr))
		dw_free_protect(ptr);
	else
		__libc_free(ptr);

	DW_LOG(TRACE, MAIN, "Free %p\n", ptr);
}
